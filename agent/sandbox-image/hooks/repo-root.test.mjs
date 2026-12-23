// Every Stop hook reads the repo from its git top-level (lib/repo-root.mjs), never from the Stop
// input's `cwd` -- the session's current directory, a subdirectory whenever the model last `cd`'d
// into one. Live (acceptance run b5, thread cbeaf19f): the model's last Bash commands ran in
// apps/web, check-otel-signal-stop found no tech-stack record there and allowed a React app with no
// OpenTelemetry signal -- an INFRA RETRY.
//
// Each of the 20 Stop hooks runs one blocking fixture twice, from the repo root and from apps/web,
// and must give the same verdict and the same message both times. Under Claude Code the lookup
// starts from CLAUDE_PROJECT_DIR, so a nested repo, a cwd outside the repo and its parent read the
// project too. Cases needing bash, git, python3, bandit, mermaid-cli, defusedxml, flock or an
// /opt/aidw-hooks helper are skipped where one is missing (a Windows dev box) -- run them in the
// sandbox image as `agent`, where all of them run.
//
// Run: `node --test agent/sandbox-image/hooks/repo-root.test.mjs`
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";
import { mkdirSync, mkdtempSync, readdirSync, readFileSync, realpathSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { repoRoot } from "./lib/repo-root.mjs";
import { BLOCKS, runHook, skipUnless } from "./fixtures/stop-hook-cases.mjs";

const HERE = dirname(fileURLToPath(import.meta.url));
const SUBDIR = "apps/web";
const HAS_GIT = spawnSync("git", ["--version"]).status === 0;
const same = (a, b) => assert.equal(realpathSync.native(a), realpathSync.native(b));
// A fail-open log's entries without their timestamps.
const failOpens = (log) => log.split("\n").filter(Boolean).map((line) => ({ ...JSON.parse(line), ts: undefined }));

function withDir(fn) {
  const dir = mkdtempSync(join(tmpdir(), "aidw-repo-root-"));
  try {
    fn(dir);
  } finally {
    rmSync(dir, { recursive: true, force: true, maxRetries: 3 });
  }
}

/** Runs `fn` with `vars` set in this process's env (undefined unsets one), then restores them. */
function withEnv(vars, fn) {
  const saved = Object.fromEntries(Object.keys(vars).map((k) => [k, process.env[k]]));
  const set = (k, v) => {
    if (v === undefined) delete process.env[k];
    else process.env[k] = v;
  };
  try {
    for (const [k, v] of Object.entries(vars)) set(k, v);
    fn();
  } finally {
    for (const [k, v] of Object.entries(saved)) set(k, v);
  }
}
const COPILOT = { CLAUDE_PROJECT_DIR: undefined };
const gitInit = (dir) => assert.equal(spawnSync("git", ["init", "-q"], { cwd: dir }).status, 0, `git init ${dir}`);

test("repoRoot: a subdirectory resolves to the top-level, the top-level to itself", { skip: !HAS_GIT && "needs git" }, () => {
  withEnv(COPILOT, () => withDir((root) => {
    gitInit(root);
    mkdirSync(join(root, SUBDIR), { recursive: true });
    same(repoRoot({ cwd: join(root, SUBDIR) }), root);
    same(repoRoot({ cwd: root }), root);
  }));
});

test("repoRoot: a directory outside any repo falls back to the cwd as given", { skip: !HAS_GIT && "needs git" }, () => {
  // Whatever encloses the temp dir (a dotfiles repo in a home dir) is out of git's reach.
  withEnv({ ...COPILOT, GIT_CEILING_DIRECTORIES: tmpdir() }, () => withDir((dir) => assert.equal(repoRoot({ cwd: dir }), dir)));
});

test("repoRoot: no cwd in the input is the process's own '.'", () => {
  withEnv(COPILOT, () => {
    for (const input of [{}, { cwd: "" }, undefined, null]) assert.equal(repoRoot(input), ".", JSON.stringify(input));
  });
});

test("repoRoot: with CLAUDE_PROJECT_DIR, a nested repo, a cwd outside the repo and its parent all read the project", { skip: !HAS_GIT && "needs git" }, () => {
  withDir((root) => withDir((outside) => {
    gitInit(root);
    mkdirSync(join(root, "apps/api"), { recursive: true });
    gitInit(join(root, "apps/api"));
    // Without it (Copilot), the nested repo answers for itself, as before.
    withEnv(COPILOT, () => same(repoRoot({ cwd: join(root, "apps/api") }), join(root, "apps/api")));
    withEnv({ CLAUDE_PROJECT_DIR: root }, () => {
      for (const cwd of [join(root, "apps/api"), outside, dirname(root), join(root, SUBDIR), undefined]) same(repoRoot({ cwd }), root);
    });
  }));
});

test("repoRoot: one git lookup per start directory, reused by every later call", { skip: !HAS_GIT && "needs git" }, () => {
  withEnv(COPILOT, () => withDir((root) => {
    gitInit(root);
    mkdirSync(join(root, "apps/memo"), { recursive: true });
    same(repoRoot({ cwd: join(root, "apps/memo") }), root);
    rmSync(join(root, ".git"), { recursive: true, force: true });
    same(repoRoot({ cwd: join(root, "apps/memo") }), root);
  }));
});

test("no Stop hook reads the Stop input's cwd itself: each takes lib/repo-root.mjs's answer", () => {
  const hooks = readdirSync(HERE).filter((f) => f.endsWith("-stop.mjs"));
  const libs = readdirSync(join(HERE, "lib")).filter((f) => f.endsWith(".mjs") && f !== "repo-root.mjs").map((f) => `lib/${f}`);
  assert.equal(hooks.length, 20, `the 20 Stop hooks: ${hooks}`);
  // Any `cwd` property read -- input.cwd, input?.cwd, an alias's (`const i = input; i.cwd`),
  // input["cwd"] -- or a `{ cwd } = ...` destructuring. process.cwd() is the process's own.
  const DIRECT = [
    /(?<!process)\.\s*cwd\b(?!\s*\()/, // input.cwd, input?.cwd, i.cwd -- never process.cwd()
    /\[\s*["'`]cwd["'`]\s*\]/, // input["cwd"]
    /\{[^{}]*\bcwd\b[^{}]*\}\s*=(?![=>])/, // const { cwd } = ...
  ];
  for (const f of [...hooks, ...libs]) {
    const src = readFileSync(join(HERE, f), "utf8");
    for (const re of DIRECT) assert.doesNotMatch(src, re, `${f} reads the session's cwd -- use repoRoot(input) from lib/repo-root.mjs`);
    if (!hooks.includes(f)) continue;
    assert.match(src, /^import \{ repoRoot \} from "\.\/lib\/repo-root\.mjs";$/m, `${f} does not import repoRoot`);
    for (const [, rhs] of src.matchAll(/\bconst cwd\s*=\s*([^;\s][^;]*);/g)) assert.equal(rhs, "repoRoot(input)", `${f}: const cwd = ${rhs}`);
  }
});

// The seven opt-in hooks' minimal blocks, from their own test files' fixtures.
const unitTest = (ac) => `test('[${ac}] works', () => {\n  expect(run()).toBe(1);\n});\n`;
const OPT_IN = [
  {
    hook: "check-otel-signal-stop.mjs", deps: ["git", "python3"], env: { AIDW_STAGE: "minimal-code-to-green" }, expect: /^- React 19: /m,
    files: {
      ".ai-dev-workflow/02-tech-stack.approved.json": JSON.stringify({ frameworks: { status: "present", reason: "", values: ["Next.js 16 (App Router)", "React 19"] } }),
      "apps/web/package.json": JSON.stringify({ dependencies: { next: "16", react: "19", "@opentelemetry/sdk-node": "^0.52" } }),
      "apps/web/src/instrumentation.node.ts": "import { NodeSDK } from '@opentelemetry/sdk-node';",
    },
  },
  {
    hook: "check-coverage-stop.mjs", deps: ["bash", "git", "python3", "defusedxml", "flock"], env: { AIDW_STAGE: "minimal-code-to-green" },
    expect: /\(artifact bad\.json\): unparseable artifact/,
    files: {
      "apps/web/tests/e2e/notes.spec.ts": "test('[US-0001.4] lists every note', async ({ page }) => {\n  await expect(page.getByTestId('note-list')).toBeVisible();\n});\n",
      "apps/web/src/notes.test.ts":
        "test('[US-0001.4] returns every stored note', () => {\n  expect(listNotes(store).length).toBe(150);\n});\n" +
        "test('[US-0001.4] returns the newest note first', () => {\n  expect(listNotes(store)[0].id).toBe('n150');\n});\n",
      // One entry replayed under its own root, one that leaves an unparseable artifact.
      ".ai-dev-workflow/coverage-commands.json": JSON.stringify({ entries: [
        { root: "apps/web", command: "printf '%s' '{\"total\":{\"lines\":{\"total\":10,\"covered\":10},\"branches\":{\"total\":2,\"covered\":2}}}' > web.json", artifact: "apps/web/web.json", format: "istanbul-json-summary" },
        { root: "", command: "printf 'not json' > bad.json", artifact: "bad.json", format: "istanbul-json-summary" },
      ] }),
    },
  },
  {
    hook: "check-ac-residue-stop.mjs", deps: ["bash", "git", "python3"], env: { AIDW_STAGE: "ac-to-tests" }, expect: /notes\.test\.ts: US-0002\.1/,
    files: {
      ".ai-dev-workflow/spec/ledger.json": JSON.stringify({ entries: [
        { id: "US-0001.1", kind: "acceptance_criterion", status: "active" },
        { id: "US-0002.1", kind: "acceptance_criterion", status: "retired" },
      ] }),
      "apps/web/src/notes.test.ts": unitTest("US-0001.1") + unitTest("US-0002.1"),
    },
  },
  {
    hook: "check-test-quality-stop.mjs", deps: ["bash", "git", "python3"], env: { AIDW_STAGE: "ac-to-tests" }, expect: /totals the cart/,
    files: { "apps/web/src/cart.test.ts": "test('[US-0002.1] totals the cart', () => {\n  expect(true).toBe(false);\n});\n" },
  },
  {
    hook: "check-testid-locators-stop.mjs", deps: ["bash", "git", "python3"], env: { AIDW_STAGE: "e2e" }, expect: /save\.spec\.ts: \.getByRole\('button'/,
    files: {
      "apps/web/tests/e2e/save.spec.ts":
        "test('[US-0001.1] saves', async ({ page }) => {\n  await page.getByRole('button', { name: 'Save' }).click();\n  await expect(page.getByTestId('ok')).toBeVisible();\n});\n",
    },
  },
  {
    hook: "check-config-declared-stop.mjs", deps: ["git", "python3"], env: { AIDW_STAGE: "minimal-code-to-green" }, expect: /^- MAIL_API_URL$/m,
    files: {
      "agent-work/config-names.json": "[]",
      "apps/web/src/mail.ts": "export const url = process.env.MAIL_API_URL;\n",
    },
  },
  {
    hook: "check-design-static-stop.mjs", deps: ["git", "codescan/design_static_checks.py"], env: { AIDW_STAGE: "minimal-code-to-green" }, expect: /apps\/web\/src\/card\.css:2: width: 600px;/,
    files: {
      "design/tokens.css": ":root {\n  --color-primary: #b8422e;\n}\n",
      "apps/web/src/card.css": ".card {\n  width: 600px;\n}\n",
    },
  },
  {
    hook: "check-wireframe-testids-stop.mjs", deps: ["git", "python3"], env: { AIDW_STAGE: "minimal-code-to-green", AIDW_RUN_ID: "r1" },
    expect: /^- notes \(\.ai-dev-workflow\/plan\/wireframes\/notes\.html\): note-badge$/m,
    files: {
      ".ai-dev-workflow/04-plan.approved.json": JSON.stringify({ wireframes: { status: "present", reason: "", values: [
        { screen: "notes", ac_ids: ["US-0001.1"], html_source: '<ul data-testid="note-list"></ul><b data-testid="note-badge"></b>' },
      ] } }),
      ".ai-dev-workflow/spec/ledger.json": JSON.stringify({ entries: [{ id: "US-0001.1", kind: "acceptance_criterion", first_seen_run_id: "r1" }] }),
      "apps/web/src/Notes.tsx": '<ul data-testid="note-list"></ul>',
    },
  },
];

test("the subdirectory cases below cover every Stop hook on disk", () => {
  const onDisk = readdirSync(HERE).filter((f) => f.endsWith("-stop.mjs")).sort();
  assert.deepEqual([...new Set([...BLOCKS, ...OPT_IN].map((c) => c.hook))].sort(), onDisk);
});

for (const c of [...BLOCKS, ...OPT_IN]) {
  test(`${c.label ?? c.hook}: from ${SUBDIR}, the same block as from the repo root`, { skip: skipUnless([...new Set([...c.deps, "git"])]) }, () => {
    const atRoot = runHook({ ...c, from: "." });
    assert.equal(atRoot.status, 2, `the fixture blocks from the root: status=${atRoot.status} stderr=${atRoot.stderr} fail-opens=${atRoot.log}`);
    assert.match(atRoot.stderr, c.expect);
    const fromSub = runHook({ ...c, from: SUBDIR });
    assert.equal(fromSub.status, 2, `from ${SUBDIR}: status=${fromSub.status} stderr=${fromSub.stderr} fail-opens=${fromSub.log}`);
    assert.equal(fromSub.stderr, atRoot.stderr);
    assert.deepEqual(failOpens(fromSub.log), failOpens(atRoot.log), "the same fail-opens, in the root's log");
    assert.ok(!fromSub.stray, `nothing written under ${SUBDIR}/.ai-dev-workflow/`);
  });
}

// Claude Code sets CLAUDE_PROJECT_DIR to where it started (/workspace/repo): from a nested repo, from
// a directory outside the repo and from the repo's parent, a hook still blocks as from the root. The
// live otel case and one needing nothing.
const NESTED = "apps/api";
for (const c of [BLOCKS[0], OPT_IN[0]]) {
  test(`${c.hook}: with CLAUDE_PROJECT_DIR, a nested repo, a cwd outside the repo and the repo's parent read the project`, { skip: skipUnless([...new Set([...c.deps, "git"])]) }, () => {
    const atRoot = runHook({ ...c, from: "." });
    assert.equal(atRoot.status, 2, `the fixture blocks from the root: ${atRoot.stderr}`);
    const nested = { ...c, from: NESTED, setup: (root) => { mkdirSync(join(root, NESTED), { recursive: true }); gitInit(join(root, NESTED)); } };
    // Without the variable (Copilot) the nested repo answers for itself, as before: no records there.
    assert.equal(runHook(nested).status, 0, "Copilot: the nested repo's own top-level");
    withDir((outside) => {
      for (const from of [NESTED, outside, ".."]) {
        const r = runHook({ ...(from === NESTED ? nested : c), from, projectDir: true });
        assert.equal(r.status, 2, `from ${from}: status=${r.status} stderr=${r.stderr} fail-opens=${r.log}`);
        assert.equal(r.stderr, atRoot.stderr, `from ${from}`);
        assert.ok(!r.stray, `nothing written under ${from}/.ai-dev-workflow/`);
      }
    });
  });
}

// A fail-open logged from a subdirectory lands in the repo root's .ai-dev-workflow/, where
// exit_nodes.py reads it: a hook's own (an unreadable transcript, or stdin that isn't JSON -- logged
// before the input names any cwd) and lib/renudge.mjs's (an active Stop with no state from its first).
const FAIL_OPENS = [
  {
    hook: "require-skills-stop.mjs", deps: [], env: { AIDW_STAGE: "specification", AIDW_REQUIRED_SKILLS: "brainstorming" },
    what: "stdin that isn't JSON", stdin: "not json", reason: /"hook":"require-skills-stop".*"unreadable or invalid stdin JSON"/,
  },
  {
    hook: "require-skills-stop.mjs", deps: [], env: { AIDW_STAGE: "specification", AIDW_REQUIRED_SKILLS: "brainstorming" },
    what: "an unreadable transcript", input: { transcript_path: "/nonexistent/transcript.jsonl" }, reason: /"hook":"require-skills-stop".*"unreadable transcript file"/,
  },
  {
    hook: "check-adversarial-stop.mjs", deps: [], env: { AIDW_STAGE: "adversarial-compliance" },
    what: "an unreadable transcript", input: { transcript_path: "/nonexistent/transcript.jsonl" }, reason: /"hook":"check-adversarial-stop".*"unreadable transcript file"/,
  },
  {
    ...OPT_IN[0], what: "no re-nudge state", input: { stop_hook_active: true }, reason: /"hook":"check-otel-signal-stop".*"no re-nudge state for an active Stop"/,
  },
];

for (const c of FAIL_OPENS) {
  test(`${c.hook}: a fail-open (${c.what}) from ${SUBDIR} is logged at the repo root`, { skip: skipUnless([...new Set([...c.deps, "git"])]) }, () => {
    const r = runHook({ ...c, from: SUBDIR });
    assert.equal(r.status, 0, r.stderr);
    assert.match(r.log, c.reason);
    assert.ok(!r.stray, `nothing written under ${SUBDIR}/.ai-dev-workflow/`);
  });
}
