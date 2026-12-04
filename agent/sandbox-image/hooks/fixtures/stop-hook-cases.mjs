// Test support: one real block per Stop hook that had no block test of its own before the final-JSON
// line (bb86637), and the runner every such case goes through. Shared by stop-hook-final-json.test.mjs
// and repo-root.test.mjs (which runs each case again from a subdirectory of its fixture repo).
//
// The cases marked `deps: []` need nothing; the rest need bash, git, python3, bandit, mermaid-cli,
// defusedxml, flock or a helper under /opt/aidw-hooks/, and are skipped where one is missing (a
// Windows dev box) -- run them in the sandbox image as `agent`, where all of them run.
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { randomUUID } from "node:crypto";
import { fileURLToPath } from "node:url";
import { dirname, isAbsolute, join } from "node:path";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";

const HOOKS = join(dirname(fileURLToPath(import.meta.url)), "..");
export const FAIL_OPEN_LOG = ".ai-dev-workflow/hook-fail-opens.jsonl";
const runs = (cmd, args) => spawnSync(cmd, args).status === 0;
const HAVE = {
  bash: existsSync("/bin/bash"),
  git: runs("git", ["--version"]),
  python3: runs("python3", ["-c", "pass"]),
  bandit: runs("bandit", ["--version"]),
  mmdc: runs("mmdc", ["--version"]),
  defusedxml: runs("python3", ["-c", "import defusedxml"]),
  flock: existsSync("/usr/bin/flock"),
};
// The python helpers these hooks call live at /opt/aidw-hooks/ (the image's byte-identical copies).
const helper = (name) => existsSync(`/opt/aidw-hooks/${name}`);
export const skipUnless = (deps) => {
  const missing = deps.filter((d) => !(d.endsWith(".py") ? helper(d) && HAVE.python3 : HAVE[d]));
  return missing.length > 0 && `needs ${missing.join(", ")}`;
};

export const SPEC_DRAFT = ".ai-dev-workflow/spec/draft-specification.json";
export const LEDGER = ".ai-dev-workflow/spec/ledger.json";
export const STEPS = ".ai-dev-workflow/plan/_draft/steps.json";
export const MANIFEST = ".ai-dev-workflow/plan/_draft/manifest.json";
export const COVERAGE_COMMANDS = ".ai-dev-workflow/coverage-commands.json";
export const ledger = (ids) => JSON.stringify({ entries: ids.map((id) => ({ id, kind: "acceptance_criterion", status: "active" })) });
const finalReply = (doc) => JSON.stringify({ type: "assistant", message: { content: [{ type: "text", text: JSON.stringify(doc) }] } }) + "\n";
// Off for every case unless it sets them: a value leaking in from the caller's env would change scope.
// CLAUDE_PROJECT_DIR too: lib/repo-root.mjs starts from it, so a caller's own would move every case.
const QUIET_ENV = { AIDW_RUN_ID: "", AIDW_BASELINE_COMMIT: "", AIDW_AUDIT_FULL_READ_FILE: "", AIDW_REQUIRED_SKILLS: "", CLAUDE_PROJECT_DIR: "" };

/** Runs the real hook against a fresh temp dir holding `files`; `setup(root)` runs before it. With
 * `from` (a path relative to the fixture, or an absolute one), the fixture is a git repo and the hook
 * runs from that directory: it is both the process's cwd and the Stop input's `cwd`, as after the
 * model's own `cd` there. `projectDir` sets CLAUDE_PROJECT_DIR to the fixture, as Claude Code does.
 * `input` overrides fields of the Stop input; `stdin` replaces it with raw text. */
export function runHook({ hook, env, files = {}, setup, transcript, from, projectDir, input: overrides, stdin }) {
  const root = mkdtempSync(join(tmpdir(), "aidw-final-json-"));
  for (const [rel, content] of Object.entries(files)) {
    mkdirSync(dirname(join(root, rel)), { recursive: true });
    writeFileSync(join(root, rel), content);
  }
  setup?.(root);
  let cwd = root;
  if (from !== undefined) cwd = isAbsolute(from) ? from : join(root, from);
  if (from !== undefined) {
    if (!existsSync(join(root, ".git"))) assert.equal(spawnSync("git", ["init", "-q"], { cwd: root }).status, 0, "git init");
    mkdirSync(cwd, { recursive: true });
  }
  const input = { cwd, session_id: randomUUID(), stop_hook_active: false };
  if (transcript !== undefined) {
    input.transcript_path = join(root, "transcript.jsonl");
    writeFileSync(input.transcript_path, transcript);
  }
  const r = spawnSync(process.execPath, [join(HOOKS, hook)], {
    cwd, env: { ...process.env, ...QUIET_ENV, ...(projectDir ? { CLAUDE_PROJECT_DIR: root } : {}), ...env },
    input: stdin ?? JSON.stringify({ ...input, ...overrides }), encoding: "utf8", timeout: 280000,
  });
  const log = existsSync(join(root, FAIL_OPEN_LOG)) ? readFileSync(join(root, FAIL_OPEN_LOG), "utf8") : "";
  // Anything a hook wrote under .ai-dev-workflow/ of the directory it ran from, when that isn't the root.
  const stray = cwd !== root && existsSync(join(cwd, ".ai-dev-workflow"));
  rmSync(root, { recursive: true, force: true, maxRetries: 3 });
  return { ...r, log, stray };
}

// One real block per hook that never had the final-JSON line (the seven opt-in hooks' own tests cover theirs).
export const BLOCKS = [
  {
    hook: "check-plan-citations-stop.mjs", deps: [], env: { AIDW_STAGE: "plan" }, expect: /cites no acceptance criteria/,
    files: { [LEDGER]: ledger(["US-0001.1"]), [STEPS]: JSON.stringify({ plan_steps: [{ id: "PS-1", title: "x", ac_ids: [], kind: "feature" }] }) },
  },
  {
    hook: "check-plan-schema-stop.mjs", deps: [], env: { AIDW_STAGE: "plan" }, expect: /plan's own files have problems/,
    files: { [MANIFEST]: JSON.stringify({ diagrams: [{ name: "data-model", type: "er" }] }) },
  },
  {
    // The helper's own unsafe-name rejection is a non-infra render failure, so this block needs no
    // Chromium; the case below renders a real syntax error.
    hook: "check-diagram-render-stop.mjs", deps: ["diagram_render_checks.py"], env: { AIDW_STAGE: "plan" }, expect: /failed to render/,
    files: { [MANIFEST]: JSON.stringify({ diagrams: [{ name: "bad name", kind: "user_flow" }] }), ".ai-dev-workflow/plan/_draft/diagrams/bad name.mmd": "graph TD\n  A-->B\n" },
  },
  {
    // A real Mermaid syntax error through mmdc and headless Chromium: the block names mmdc's own
    // parse error (on its stderr, 8f9a531), never a fail-open read as infra.
    label: "check-diagram-render-stop.mjs (a real broken .mmd)", hook: "check-diagram-render-stop.mjs",
    deps: ["diagram_render_checks.py", "mmdc"], env: { AIDW_STAGE: "plan" }, expect: /^- flow: [^\n]*Parse error on line \d+:[^\n]*got 'EOF'/m,
    files: { [MANIFEST]: JSON.stringify({ diagrams: [{ name: "flow", kind: "user_flow" }] }), ".ai-dev-workflow/plan/_draft/diagrams/flow.mmd": "graph TD\n  A-->\n" },
  },
  {
    hook: "check-diagram-staleness-stop.mjs", deps: ["git"], env: { AIDW_STAGE: "plan" }, expect: /^- diagram data-model$/m,
    files: { [MANIFEST]: JSON.stringify({ diagrams: [{ name: "data-model", kind: "er" }] }) },
    setup: (root) => {
      const git = (...args) => assert.equal(spawnSync("git", ["-c", "user.email=t@t", "-c", "user.name=t", ...args], { cwd: root }).status, 0, args.join(" "));
      git("init", "-q");
      mkdirSync(join(root, ".ai-dev-workflow/plan/_draft/diagrams"), { recursive: true });
      writeFileSync(join(root, ".ai-dev-workflow/plan/_draft/diagrams/data-model.mmd"), "erDiagram\n  A ||--o{ B : has\n");
      git("add", "-A");
      git("commit", "-qm", "diagram");
      writeFileSync(join(root, ".ai-dev-workflow/03-specification.approved.json"), "{}");
      git("add", "-A");
      git("commit", "-qm", "spec");
    },
  },
  {
    hook: "check-full-read-stop.mjs", deps: [], env: { AIDW_STAGE: "plan", AIDW_AUDIT_FULL_READ_FILE: STEPS }, expect: /view the WHOLE/,
    files: { [STEPS]: JSON.stringify({ plan_steps: [] }) }, transcript: "",
  },
  {
    hook: "check-ledger-sync-stop.mjs", deps: ["ledger_sync_checks.py"], env: { AIDW_STAGE: "specification" }, expect: /specification draft has problems/,
    files: { [SPEC_DRAFT]: JSON.stringify({ user_stories: [] }) },
  },
  {
    hook: "check-narrative-format-stop.mjs", deps: ["narrative_format_checks.py"], env: { AIDW_STAGE: "specification" }, expect: /narratives don't match/,
    files: { [SPEC_DRAFT]: JSON.stringify({ user_stories: [{ id: "US-0001", narrative: "The system stores notes" }] }) },
  },
  {
    hook: "check-citation-drop-stop.mjs", deps: [], env: { AIDW_STAGE: "specification" }, expect: /reconstructed from memory/,
    files: { [LEDGER]: ledger(["US-0001.1", "US-0001.2", "US-0001.3", "US-0001.4"]), [SPEC_DRAFT]: JSON.stringify({ user_stories: [] }) },
  },
  {
    hook: "check-adversarial-stop.mjs", deps: ["adversarial_audit_checks.py"], env: { AIDW_STAGE: "adversarial-compliance" }, expect: /does NOT conform/,
    transcript: finalReply({ readiness: true, report: { overall_verdict: "fails_to_conform" } }),
  },
  {
    hook: "check-remediation-stop.mjs", deps: ["remediation_evaluate_checks.py"], env: { AIDW_STAGE: "remediation" }, expect: /Remediation is not complete/,
    files: { ".ai-dev-workflow/repo-scan-latest.json": "{}" }, transcript: finalReply({ readiness: true, findings_addressed: [] }),
  },
  {
    hook: "check-quick-scan-stop.mjs", deps: ["quick_scan.py", "bash", "bandit"], env: { AIDW_STAGE: "minimal-code-to-green" }, expect: /fast SAST finding/,
    // A deliberate bandit B602 finding: written to a temp dir for bandit to flag, never run.
    files: { "app.py": "import subprocess\n\n\ndef run(cmd):\n    return subprocess.call(cmd, shell=True)\n", "agent-work/.keep": "" },
  },
  {
    hook: "require-skills-stop.mjs", deps: [], env: { AIDW_STAGE: "specification", AIDW_REQUIRED_SKILLS: "brainstorming" }, expect: /required skills/,
    transcript: "",
  },
];
