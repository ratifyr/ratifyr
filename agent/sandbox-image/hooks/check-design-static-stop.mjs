#!/usr/bin/env node
// Stop hook: the code-writing turns' same-turn nudge for the two design static checks -- a color
// literal where a design token (design/tokens.css) belongs, and a fixed width that overflows a phone
// screen. The authoritative gate is verify's code.design_tokens / code.responsive_widths
// (design_tokens_gate.py); this catches the same lines while the model still has the file open,
// instead of one redraft later. A nudge, never a block of its own: every malfunction FAILS OPEN.
//
// WHY A PYTHON SUBPROCESS, NOT A JS PORT: codescan's design_static_checks.py (beside this hook in
// /opt/aidw-hooks/codescan/, from the commit the agent pins) is the ONE implementation both the gate
// and this hook run. Its `--check-hook` takes {root, diff, untracked} and does the file selection
// (style suffixes, tests, build output), the size cap and the tokens.css read itself, so none of that
// is repeated here.
//
// "Changed" = the lines `git diff -U0` adds against AIDW_BASELINE_COMMIT (the stage's start; only
// stages with capture_baseline_commit have one) -- or HEAD when it is unset -- plus untracked files
// whole: code that was there before is not this turn's to fix. The color rule runs only when
// design/tokens.css exists; the width rule whenever a style-bearing file changed.
//
// The module's lexer is quadratic on one pathological long line, so the spawn is bounded: a timeout
// is a fail-open, never a hung turn.
//
// OPT-IN RE-NUDGE (R3, lib/renudge.mjs): an active Stop re-runs the check and blocks once more only
// on a finding this turn has not seen. Finding key: `<rule>:<path> :: <source line>`.
import { spawnSync } from "node:child_process";
import { pyHelper } from "./lib/py-helper.mjs";
import { repoRoot } from "./lib/repo-root.mjs";
import { decide, FINAL_JSON_LINE } from "./lib/renudge.mjs";
import { failOpener, renudgeInput, runPyCheck } from "./lib/stop-hook.mjs";

const HOOK_NAME = "check-design-static-stop";
const stage = process.env.AIDW_STAGE || "unknown";
// The stages that write application code: minimal-code-to-green, remediation, e2e's fixer and the
// targeted-fix pass. (The test-writing and audit stages never author styles.)
const STAGES = new Set(["minimal-code-to-green", "remediation", "e2e", "targeted-fix"]);
if (!STAGES.has(stage)) process.exit(0);

// codescan's copy beside this hook in the image; a checkout has none (the node tests skip there).
const HELPER = pyHelper("codescan/design_static_checks.py", import.meta.url);
const GIT_TIMEOUT_MS = 5_000;
const CALL_TIMEOUT_MS = 15_000; // under the 30s Stop-hook timeout with both git calls
const MAX_BUFFER = 64 * 1024 * 1024;
const FINDINGS_SHOWN = 20;
// The flags design_tokens_gate's change listing uses: a .gitattributes this turn added, or a
// textconv/ext-diff driver, must not change what the diff says.
const DIFF_ARGS = [
  "-c", "core.attributesFile=/dev/null", "-c", "core.quotePath=false", "-c", "core.fsmonitor=false",
  "diff", "-U0", "--no-color", "--no-ext-diff", "--no-textconv", "--no-renames", "--src-prefix=a/", "--dst-prefix=b/",
];
const LEADS = {
  "design-colors": "These lines hardcode a color instead of using the design tokens (var(--color-*) from design/tokens.css):",
  "responsive-widths": "These lines set a fixed width that overflows a phone screen (use a fluid width, max-width, or a breakpoint):",
};

const input = renudgeInput(HOOK_NAME, stage);
const cwd = repoRoot(input);
const failOpen = failOpener(HOOK_NAME, stage, cwd);

/** `git <args>` from the repo root: its stdout, or null when git failed or timed out. */
function git(args, env = {}) {
  const proc = spawnSync("git", args, {
    cwd, encoding: "utf8", timeout: GIT_TIMEOUT_MS, maxBuffer: MAX_BUFFER, env: { ...process.env, ...env },
  });
  return proc.status === 0 ? proc.stdout : null;
}

const rawBaseline = process.env.AIDW_BASELINE_COMMIT || "";
const baseline = /^[0-9a-f]{7,40}$/i.test(rawBaseline) ? rawBaseline : "";
let diff = git([...DIFF_ARGS, baseline || "HEAD", "--"], { GIT_NO_REPLACE_OBJECTS: "1" });
// No commit yet (an unborn HEAD) and no baseline: every file is untracked, listed below.
if (diff === null && !baseline && git(["rev-parse", "--git-dir"]) !== null) diff = "";
if (diff === null) failOpen(`git diff against ${baseline || "HEAD"} failed or timed out (not a repo?)`);
const untrackedOut = git(["-c", "core.quotePath=false", "ls-files", "-z", "--others", "--exclude-standard"]);
if (untrackedOut === null) failOpen("git ls-files failed or timed out (not a repo?)");
const untracked = untrackedOut.split("\0").filter(Boolean);
if (!diff.trim() && untracked.length === 0) process.exit(0); // nothing changed this turn

const findings =
  runPyCheck(HOOK_NAME, stage, cwd, HELPER, { root: cwd, diff, untracked }, { timeout: CALL_TIMEOUT_MS, maxBuffer: MAX_BUFFER }) ??
  process.exit(0);
if (!Array.isArray(findings)) failOpen("design_static_checks.py output is not a list");

const keys = findings.map((f) => `${f.rule}:${f.path} :: ${f.text}`);
if (decide(HOOK_NAME, input, keys) === "allow") process.exit(0);

// One paragraph per rule, so a model fixing one does not read the other's lines as outstanding work.
let message = "";
for (const [rule, lead] of Object.entries(LEADS)) {
  const found = findings.filter((f) => f.rule === rule);
  if (found.length === 0) continue;
  message += `${lead} close this now, in this same turn, before finishing.\n`;
  message += found.slice(0, FINDINGS_SHOWN).map((f) => `  - ${f.path}:${f.line}: ${f.text} -- ${f.fix}`).join("\n") + "\n";
  if (found.length > FINDINGS_SHOWN) message += `  - and ${found.length - FINDINGS_SHOWN} more\n`;
}
process.stderr.write(`${message}${FINAL_JSON_LINE}\n`);
process.exit(2);
