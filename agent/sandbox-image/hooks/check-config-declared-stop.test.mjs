// check-config-declared-stop.mjs: blocks (exit 2, naming each name and the aidw-config command) when
// changed or untracked source reads a config setting that is neither in the repo's list (the
// agent-work/config-names.json snapshot) nor declared this turn (agent-work/config-declarations.jsonl);
// allows a listed or declared one; reads from the repo root after a `cd` (Review Focus 5); gates on
// stage; re-nudges once on a new name at an active Stop. The hook calls the mirrored config_names.py
// beside it, so the blocking tests are skipped where bash/git/python3 aren't runnable (a Windows dev
// box) -- run them in the sandbox image as `agent`.
//
// Run: `node --test agent/sandbox-image/hooks/check-config-declared-stop.test.mjs`
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";
import { appendFileSync, mkdirSync } from "node:fs";
import { FINAL_JSON_LINE } from "./lib/renudge.mjs";
import { SKIP_UNLESS_HOOK_DEPS, failOpens, harness, makeRepo, stopInput, writeFiles } from "./fixtures/renudge-harness.mjs";

const HOOK_PATH = join(dirname(fileURLToPath(import.meta.url)), "check-config-declared-stop.mjs");
const CODE_STAGE = { AIDW_STAGE: "minimal-code-to-green", AIDW_BASELINE_COMMIT: "", CLAUDE_PROJECT_DIR: "" };
const SNAPSHOT = "agent-work/config-names.json";
const DECLARATIONS = "agent-work/config-declarations.jsonl";
const snapshot = (...names) => JSON.stringify(names.map((name) => ({ name, kind: "value", purpose: "", required_at_startup: false, proposed: false, value: "" })));

/** A repo whose new mail module reads MAIL_API_URL (undeclared) and PAGE_SIZE (listed), plus a
 * reserved name and a sign-in name the agent could never declare. */
function app() {
  return makeRepo({
    [SNAPSHOT]: snapshot("PAGE_SIZE"),
    "apps/web/src/mail.ts": "export const url = process.env.MAIL_API_URL;\nconst n = process.env.PAGE_SIZE;\n" +
      "if (process.env.NODE_ENV === 'test') {}\nconst id = process.env.AzureAd__ClientId;\n",
    "apps/web/README.md": "process.env.NOT_SOURCE",
  });
}
const declare = (root, name) => {
  mkdirSync(join(root, "agent-work"), { recursive: true });
  appendFileSync(join(root, DECLARATIONS), JSON.stringify({ name, secret: false, purpose: "p", required_at_startup: false }) + "\n");
};

test("an undeclared read blocks with the final-JSON line; a declared or listed one is allowed", { skip: SKIP_UNLESS_HOOK_DEPS }, () => {
  const h = harness(HOOK_PATH, app(), CODE_STAGE);
  try {
    let r = h.stop("first");
    assert.equal(r.status, 2, r.stderr);
    assert.match(r.stderr, /^- MAIL_API_URL$/m);
    assert.ok(!/PAGE_SIZE|NODE_ENV|AzureAd|NOT_SOURCE/.test(r.stderr), r.stderr);
    assert.match(r.stderr, /aidw-config declare NAME --purpose/);
    assert.match(r.stderr, /\[config:NAME\]/);
    assert.ok(r.stderr.endsWith(`\n${FINAL_JSON_LINE}\n`), r.stderr);
    assert.deepEqual(h.state(), { seen: ["undeclared:MAIL_API_URL"], renudges: 0 });

    declare(h.root, "MAIL_API_URL");
    r = h.stop("first");
    assert.equal(r.status, 0, r.stderr);
    // Listed in the snapshot (the next harvest moved it there) is as good as declared.
    writeFiles(h.root, { [SNAPSHOT]: snapshot("PAGE_SIZE", "MAIL_API_URL"), [DECLARATIONS]: "" });
    assert.equal(h.stop("first").status, 0);
    assert.equal(failOpens(h.root), 0, "a real answer is never a fail-open");
  } finally {
    h.cleanup();
  }
});

test("AIDW_SHELL=0 (a turn with no shell) allows an undeclared read -- the harvest records it; AIDW_SHELL=1 or unset blocks", { skip: SKIP_UNLESS_HOOK_DEPS }, () => {
  for (const [shell, status] of [["0", 0], ["1", 2], [undefined, 2]]) {
    const h = harness(HOOK_PATH, app(), { ...CODE_STAGE, AIDW_SHELL: shell });
    try {
      const r = h.stop("first");
      assert.equal(r.status, status, `AIDW_SHELL=${shell}: ${r.stderr}`);
      if (shell === "0") assert.equal(failOpens(h.root), 0, "an answer, not a fail-open");
    } finally {
      h.cleanup();
    }
  }
});

test("subdir_cwd: after a `cd apps/web` the hook still reads from the repo root and blocks", { skip: SKIP_UNLESS_HOOK_DEPS }, () => {
  const root = app();
  const h = harness(HOOK_PATH, root, CODE_STAGE);
  try {
    const sub = join(root, "apps/web");
    const r = spawnSync(process.execPath, [HOOK_PATH], {
      cwd: sub,
      env: { ...process.env, ...CODE_STAGE },
      // No usable session id: no re-nudge state to write outside the harness's own temp dir.
      input: JSON.stringify(stopInput("first", { session_id: "", cwd: sub })),
      encoding: "utf8",
      timeout: 60000,
    });
    assert.equal(r.status, 2, r.stderr);
    assert.match(r.stderr, /^- MAIL_API_URL$/m);
    assert.equal(r.stderr, h.stop("first").stderr, "the same block as from the root");
  } finally {
    h.cleanup();
  }
});

test("only files changed since AIDW_BASELINE_COMMIT, or untracked, are checked", { skip: SKIP_UNLESS_HOOK_DEPS }, () => {
  const root = makeRepo({ [SNAPSHOT]: snapshot(), "api/old.py": "import os\nOLD = os.environ['OLD_SETTING']\n" });
  const git = (...args) => spawnSync("git", ["-c", "user.email=t@t", "-c", "user.name=t", ...args], { cwd: root, encoding: "utf8" });
  assert.equal(git("add", "-A").status, 0);
  assert.equal(git("commit", "-qm", "base").status, 0);
  const base = git("rev-parse", "HEAD").stdout.trim();
  const h = harness(HOOK_PATH, root, { ...CODE_STAGE, AIDW_BASELINE_COMMIT: base });
  try {
    assert.equal(h.stop("first").status, 0, "existing code reads are the harvest's (found in existing code), not a nudge");
    writeFiles(root, { "api/old.py": "import os\nOLD = os.environ['OLD_SETTING']\nNEW = os.getenv('NEW_SETTING')\n" });
    const r = h.stop("first");
    assert.equal(r.status, 2, r.stderr);
    assert.match(r.stderr, /^- NEW_SETTING$/m);
    assert.match(r.stderr, /^- OLD_SETTING$/m, "a changed file is checked whole");
  } finally {
    h.cleanup();
  }
});

test("re-nudge: a new undeclared name at an active Stop blocks once more, naming it", { skip: SKIP_UNLESS_HOOK_DEPS }, () => {
  const h = harness(HOOK_PATH, app(), CODE_STAGE);
  try {
    assert.equal(h.stop("first").status, 2);
    assert.equal(h.stop("active").status, 0, "the same finding never re-nudges");

    // The fix declares MAIL_API_URL but adds a read of SMTP_HOST: a new finding.
    declare(h.root, "MAIL_API_URL");
    writeFiles(h.root, { "apps/web/src/smtp.ts": "export const host = process.env.SMTP_HOST;\n" });
    let r = h.stop("active");
    assert.equal(r.status, 2, r.stderr);
    assert.match(r.stderr, /^- SMTP_HOST$/m);
    assert.ok(!/MAIL_API_URL/.test(r.stderr), r.stderr);
    assert.ok(r.stderr.includes(FINAL_JSON_LINE), r.stderr);

    // The cap: one re-nudge per turn.
    writeFiles(h.root, { "apps/web/src/queue.ts": "export const q = process.env.QUEUE_URL;\n" });
    r = h.stop("active");
    assert.equal(r.status, 0, r.stderr);
    assert.deepEqual(h.state(), { seen: ["undeclared:MAIL_API_URL", "undeclared:QUEUE_URL", "undeclared:SMTP_HOST"], renudges: 1 });
    assert.equal(failOpens(h.root), 0);
  } finally {
    h.cleanup();
  }
});

test("allows the platform test harness's names (BASE_URL, E2E_*, the boot's PORT), process-mode switches and a read only the harvest skips (__tests__/)", { skip: SKIP_UNLESS_HOOK_DEPS }, () => {
  const h = harness(HOOK_PATH, makeRepo({
    [SNAPSHOT]: snapshot(),
    "apps/web/tests/e2e/notes.spec.ts": "await page.goto(process.env.BASE_URL + '/notes'); const u = process.env.E2E_ADMIN_EMAIL;\n",
    "apps/web/src/__tests__/helpers.ts": "export const only = process.env.TEST_ONLY_FLAG;\n",
    // I3: NEXT_RUNTIME / CI are reserved, PORT is what every boot exports -- never the agent's to declare.
    "apps/web/instrumentation.ts": "if (process.env.NEXT_RUNTIME === 'nodejs' && !process.env.CI) listen(process.env.PORT);\n",
    // I4: .NET's options pattern reads a section, never a setting named Search -- no undeclared:Search.
    "apps/api/Program.cs": 'builder.Services.Configure<SearchOptions>(builder.Configuration.GetSection("Search"));\n',
  }), CODE_STAGE);
  try {
    const r = h.stop("first");
    assert.equal(r.status, 0, r.stderr);
    assert.equal(r.stderr, "");
    assert.equal(failOpens(h.root), 0);
  } finally {
    h.cleanup();
  }
});

test("Auth.js's AUTH_SECRET / AUTH_URL are ordinary settings: an undeclared read of them blocks like any other", { skip: SKIP_UNLESS_HOOK_DEPS }, () => {
  const h = harness(HOOK_PATH, makeRepo({
    [SNAPSHOT]: snapshot(),
    "apps/web/src/auth.ts": "export const secret = process.env.AUTH_SECRET; const url = process.env.AUTH_URL;\n",
  }), CODE_STAGE);
  try {
    const r = h.stop("first");
    assert.equal(r.status, 2, r.stderr);
    assert.match(r.stderr, /^- AUTH_SECRET$/m);
    assert.match(r.stderr, /^- AUTH_URL$/m);
    declare(h.root, "AUTH_SECRET");
    declare(h.root, "AUTH_URL");
    assert.equal(h.stop("first").status, 0, "declared: allowed");
  } finally {
    h.cleanup();
  }
});

test("exits 0 silently on a stage that writes no code", () => {
  const h = harness(HOOK_PATH, makeRepo({ "src/mail.ts": "process.env.MAIL_API_URL" }), { ...CODE_STAGE, AIDW_STAGE: "plan" });
  try {
    const r = h.stop("first");
    assert.equal(r.status, 0, r.stderr);
    assert.equal(r.stderr, "");
    assert.equal(failOpens(h.root), 0, "nothing ran, so nothing failed open");
  } finally {
    h.cleanup();
  }
});

test("fails open, never blocks, with no names snapshot", { skip: SKIP_UNLESS_HOOK_DEPS }, () => {
  const h = harness(HOOK_PATH, makeRepo({ "src/mail.ts": "process.env.MAIL_API_URL" }), CODE_STAGE);
  try {
    const r = h.stop("first");
    assert.equal(r.status, 0, r.stderr);
    assert.equal(failOpens(h.root), 1, "the missing snapshot is recorded via reportFailOpen");
  } finally {
    h.cleanup();
  }
});
