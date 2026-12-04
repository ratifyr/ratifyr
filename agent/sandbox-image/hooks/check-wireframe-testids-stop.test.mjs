// check-wireframe-testids-stop.mjs: blocks (exit 2, naming the missing value) when a touched
// screen's wireframe names an element the source never renders, passes once it is rendered, gates on
// stage and run id, and fails open (never crashes, never blocks) when python can't answer. The hook
// resolves its helper next to itself, so the blocking tests run the mirrored
// wireframe_testid_checks.py in this directory; they need `python3` and `git` on PATH and are skipped
// where python3 isn't runnable (a Windows dev box). The helper's own logic is pinned by
// `uv run python -m src.gates.wireframe_testid_checks`.
//
// Run: `node --test agent/sandbox-image/hooks/check-wireframe-testids-stop.test.mjs`
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";
import { mkdtempSync, mkdirSync, writeFileSync, readFileSync, existsSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { FINAL_JSON_LINE } from "./lib/renudge.mjs";
import { SKIP_UNLESS_HOOK_DEPS, failOpens, harness } from "./fixtures/renudge-harness.mjs";

const HOOK_PATH = join(dirname(fileURLToPath(import.meta.url)), "check-wireframe-testids-stop.mjs");
const FAIL_OPEN_LOG = ".ai-dev-workflow/hook-fail-opens.jsonl";
const HAS_PYTHON = spawnSync("python3", ["-c", "pass"]).status === 0;
const HAS_GIT = spawnSync("git", ["--version"]).status === 0;

function fixture() {
  const root = mkdtempSync(join(tmpdir(), "aidw-wf-testids-"));
  const write = (rel, content) => {
    mkdirSync(dirname(join(root, rel)), { recursive: true });
    writeFileSync(join(root, rel), content);
  };
  write(".ai-dev-workflow/04-plan.approved.json", JSON.stringify({ wireframes: { status: "present", reason: "", values: [
    { screen: "notes", ac_ids: ["US-0001.1"],
      html_source: '<ul data-testid="note-list"><li data-testid="note-row"></li></ul><b data-testid="note-badge"></b>' },
  ] } }));
  write(".ai-dev-workflow/spec/ledger.json", JSON.stringify({ entries: [
    { id: "US-0001.1", kind: "acceptance_criterion", first_seen_run_id: "r1" },
  ] }));
  write("apps/web/src/Notes.tsx", '<ul data-testid="note-list">{notes.map(n => <li data-testid="note-row" />)}</ul>');
  // Only a test names note-badge, and only an id-suffixed template comes close: still missing.
  write("apps/web/tests/e2e/notes.spec.ts", "await expect(page.getByTestId('note-badge')).toBeVisible();");
  write("apps/web/src/Badge.tsx", "<b data-testid={`note-badge-${n.id}`} />");
  return { root, write };
}

function run(root, env) {
  return spawnSync(process.execPath, [HOOK_PATH], {
    cwd: root, env: { ...process.env, ...env }, input: JSON.stringify({ cwd: root }), encoding: "utf8", timeout: 30000,
  });
}

const CODE_STAGE = { AIDW_STAGE: "minimal-code-to-green", AIDW_RUN_ID: "r1" };

test("blocks naming the unrendered value, then passes once it is rendered", { skip: !(HAS_PYTHON && HAS_GIT) && "needs python3 and git" }, () => {
  const { root, write } = fixture();
  try {
    assert.equal(spawnSync("git", ["init", "-q"], { cwd: root }).status, 0);
    let result = run(root, CODE_STAGE);
    assert.equal(result.status, 2, `must block; stderr=${result.stderr}`);
    assert.match(result.stderr, /code\.wireframe_testids/);
    assert.match(result.stderr, /^- notes \(\.ai-dev-workflow\/plan\/wireframes\/notes\.html\): note-badge$/m);
    assert.ok(!/note-list|note-row/.test(result.stderr.split("\n").slice(1).join("\n")), result.stderr);

    write("apps/web/src/Badge.tsx", '<b data-testid="note-badge">{n.badge}</b>');
    result = run(root, CODE_STAGE);
    assert.equal(result.status, 0, `rendered now; stderr=${result.stderr}`);
    assert.ok(!existsSync(join(root, FAIL_OPEN_LOG)), "a real answer is never a fail-open");

    // A different run's criterion: the screen isn't touched, so nothing is demanded.
    write("apps/web/src/Badge.tsx", "");
    result = run(root, { ...CODE_STAGE, AIDW_RUN_ID: "r2" });
    assert.equal(result.status, 0, result.stderr);
  } finally {
    rmSync(root, { recursive: true, force: true, maxRetries: 3 });
  }
});

test("fails open, never crashes, when python can't be run", () => {
  const { root } = fixture();
  const emptyPath = mkdtempSync(join(tmpdir(), "aidw-no-python-"));
  try {
    const result = run(root, { ...CODE_STAGE, PATH: emptyPath, Path: emptyPath });
    assert.equal(result.signal, null, `hook must not hang; stderr=${result.stderr}`);
    assert.equal(result.status, 0, `fail open, never block; stderr=${result.stderr}`);
    assert.ok(!/TypeError|is not a function|Cannot read propert/i.test(result.stderr || ""), result.stderr);
    const log = join(root, FAIL_OPEN_LOG);
    assert.ok(existsSync(log), "the failed helper call must be recorded via reportFailOpen");
    assert.match(readFileSync(log, "utf8"), /wireframe_testid_checks\.py/);
  } finally {
    rmSync(root, { recursive: true, force: true, maxRetries: 3 });
    rmSync(emptyPath, { recursive: true, force: true, maxRetries: 3 });
  }
});

test("exits 0 without calling anything on another stage or without a run id", () => {
  for (const env of [{ AIDW_STAGE: "plan", AIDW_RUN_ID: "r1" }, { AIDW_STAGE: "minimal-code-to-green", AIDW_RUN_ID: "" }]) {
    const { root } = fixture();
    try {
      const result = run(root, env);
      assert.equal(result.status, 0, JSON.stringify(env));
      assert.ok(!existsSync(join(root, FAIL_OPEN_LOG)), `nothing ran, so nothing failed open: ${JSON.stringify(env)}`);
    } finally {
      rmSync(root, { recursive: true, force: true, maxRetries: 3 });
    }
  }
});

// --- Re-nudge (ruling R3): one session through the first Stop and three active ones.
test("re-nudge: first F1 blocks, active F1 allows, a new finding re-nudges once, the next one hits the cap", { skip: SKIP_UNLESS_HOOK_DEPS }, () => {
  const { root, write } = fixture();
  assert.equal(spawnSync("git", ["init", "-q"], { cwd: root }).status, 0);
  const h = harness(HOOK_PATH, root, CODE_STAGE);
  try {
    let r = h.stop("first");
    assert.equal(r.status, 2, r.stderr);
    // The helper's own verdict -- only wireframe_testid_checks.py decides note-badge is missing.
    assert.match(r.stderr, /^- notes \(\.ai-dev-workflow\/plan\/wireframes\/notes\.html\): note-badge$/m);
    assert.ok(r.stderr.includes(FINAL_JSON_LINE), r.stderr);

    r = h.stop("active");
    assert.equal(r.status, 0, r.stderr);

    write("apps/web/src/Notes.tsx", '<ul data-testid="note-list"></ul>');
    r = h.stop("active");
    assert.equal(r.status, 2, r.stderr);
    assert.match(r.stderr, /note-row/);
    assert.ok(r.stderr.includes(FINAL_JSON_LINE), r.stderr);

    write("apps/web/src/Notes.tsx", "");
    r = h.stop("active");
    assert.equal(r.status, 0, r.stderr);
    assert.equal(failOpens(root), 0, "every allow was a real allow, never a fail-open");
  } finally {
    h.cleanup();
  }
});

test("re-nudge: a stale state is reset by a first Stop that takes the earliest exit", () => {
  const { root } = fixture();
  const h = harness(HOOK_PATH, root, { AIDW_STAGE: "minimal-code-to-green", AIDW_RUN_ID: "" });
  try {
    h.seed({ seen: ["missing-testid:stale"], renudges: 1 });
    const r = h.stop("first");
    assert.equal(r.status, 0, r.stderr);
    assert.deepEqual(h.state(), { seen: [], renudges: 0 });
    assert.equal(failOpens(h.root), 0);
  } finally {
    h.cleanup();
  }
});
