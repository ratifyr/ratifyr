#!/usr/bin/env node
// Stop hook: runs the fast, low-risk checks (formatting + a narrow SAST slice) in the SAME turn
// the draft wrote the code, instead of waiting for remediation's own separate scan/draft/audit
// round-trip to report the same thing a turn later, against a session that has already moved on
// and lost the context this one still has.
//
// User directive (2026-09-23): "fix a good portion of the SAST/quality/maintainability defects
// earlier, e.g. right at the end of mctg" -- scoped deliberately to formatting (auto-applied,
// zero judgment -- a real diff IS the fix) and a narrow SAST slice (bandit/eslint-security,
// blocked+reported so the model fixes it itself, same posture check-coverage-stop.mjs already
// has for a deterministic gap). Dead-code detection (vulture/ts-prune/knip) is deliberately NOT
// here yet -- no existing tool in repo_scan.py's TOOLS tuple covers it, and auto-removal carries
// real false-positive risk (a dynamically-referenced export) that formatting doesn't. Add it the
// same way this hook was added, once it shows up in practice.
//
// WHY A PYTHON SUBPROCESS FOR THE SAST HALF, NOT A JS PORT: the bandit/eslint-security JSON
// parsing already lives in gates/quick_scan.py -- written 2026-09-23 specifically so this hook
// (and remediation's own full scan, via repo_scan.py's TOOLS tuple importing
// quick_scan.BANDIT_COMMAND/ESLINT_SECURITY_COMMAND directly) share ONE implementation instead of
// a second, independently-drifting JavaScript copy. That module needs nothing beyond the stdlib
// and ships to /opt/aidw-hooks/quick_scan.py unmodified; this hook's only job is running the two
// tools itself, handing their raw JSON to it on stdin, and reporting what comes back on stdout.
// See that module's own docstring for the full reasoning.
//
// ALSO RUNS IN ac-to-tests (live 2026-10-22, Task 8 run a: a clear-text-protocol URL in a spec file
// ac-to-tests wrote was first seen in MCTG, whose prompt forbids editing tests): there it skips
// formatting and reports ONLY findings in test files -- the files that stage wrote -- so the
// authoring stage fixes its own lint/security findings in-turn. MCTG's behaviour is unchanged.
//
// PROVIDER-AGNOSTIC BY THE SAME MECHANISM AS check-coverage-stop.mjs: gated on
// AIDW_STAGE=minimal-code-to-green or ac-to-tests (set unconditionally for every stage/role on both Claude Code
// and Copilot CLI -- see that hook's own comment for the confirmed-identical wiring).
//
// FAILS OPEN, ALWAYS, ON ANYTHING AMBIGUOUS: no Python/JS files to check, a tool that errors or
// times out, output that won't parse -- every one of these means "nothing usable to report", not
// "block the turn". This hook's job is ONLY to catch the common, cheap, unambiguous case (a real,
// fast-to-find defect), never to second-guess or duplicate remediation's own full scan.
import { readFileSync, existsSync } from "node:fs";
import { execSync } from "node:child_process";
import { reportFailOpen } from "./lib/report-fail-open.mjs";
import { repoRoot } from "./lib/repo-root.mjs";
import { FINAL_JSON_LINE } from "./lib/renudge.mjs";
import { runPyCheck, stopInput } from "./lib/stop-hook.mjs";

const HOOK_NAME = "check-quick-scan-stop";
const stage = process.env.AIDW_STAGE || "unknown";

const TESTS_ONLY = stage === "ac-to-tests";
if (stage !== "minimal-code-to-green" && !TESTS_ONLY) process.exit(0);
// A turn with no file-edit tool -- the read-only AUDIT turn; claude_chat_model/copilot_chat_model set
// AIDW_WRITE=0 from the same grant as --tools -- can fix nothing: never scan or format for it. Unset
// (an older caller) keeps the scan.
if (process.env.AIDW_WRITE === "0") process.exit(0);
// A test path: a test directory segment (test, tests, __tests__, spec, specs, e2e, *.Test(s)) or a
// test filename stem (*.test.*, *.spec.*, test_*.py, *_test.*, *Test(s).cs). Segment-anchored, so
// src/latest.ts and attestation.py are application files. (No shared JS rule exists:
// write_scope_checks._is_test_path is Python, check-otel-signal-stop.mjs keeps a narrower local one.)
// Segment and stem matches ignore case (a .NET `Tests/` or `E2E/` folder); `*Test(s).cs` stays
// case-sensitive so latest.cs is an application file.
// Two independent shapes: a test directory segment anywhere, or a test file name at the end.
const IS_TEST_PATH_CI = [
  /(^|\/)(tests?|__tests__|specs?|e2e|[^/]*\.Tests?)\//i,
  /(^|\/)([^/]*\.(test|spec)\.[^/]+|test_[^/]*\.py|[^/]*_test\.[^/]+)$/i,
];
const IS_TEST_PATH = { test: (p) => IS_TEST_PATH_CI.some((re) => re.test(p)) || /(^|\/)[^/]*Tests?\.cs$/.test(p) };
const BASELINE = /^[0-9a-f]{7,40}$/i.test(process.env.AIDW_BASELINE_COMMIT || "") ? process.env.AIDW_BASELINE_COMMIT : null;

// One nudge per turn, never a loop -- same convention as every other Stop hook in this image.
const input = stopInput(HOOK_NAME, stage);
const cwd = repoRoot(input);

// Per-command ceiling -- this hook can fire on every turn-end attempt, not just once, so a single
// hung tool must not cost minutes every single time. Starting point, not a measured budget (see
// this hook's own PR/task notes for the "verify real wall-clock cost" follow-up) -- a command that
// needs longer than this reliably fails here and simply contributes nothing, same as any other
// infra gap; remediation's own full scan still gets its real budget on its own turn.
const TOOL_TIMEOUT_MS = 60_000;

function runIgnoringFailure(command) {
  try {
    execSync(command, { cwd, shell: "/bin/bash", timeout: TOOL_TIMEOUT_MS, stdio: "ignore" });
  } catch {
    // Fail open -- a formatter/tool exiting non-zero (nothing to format, tool missing, timeout)
    // is not this hook's problem to diagnose.
  }
}

function fileExistsMatching(probeCommand) {
  try {
    execSync(probeCommand, { cwd, shell: "/bin/bash", timeout: 10_000, stdio: "ignore" });
    return true;
  } catch {
    return false;
  }
}

// --- Formatting: 100% mechanical, auto-applied directly, never blocks --------------------------
// Same applicability probes as repo_scan.py's own _PYTHON_FILES_PROBE/_PACKAGE_JSON_PROBE
// (ToolSpec.applies) -- running a formatter against a tree with nothing of its kind is a harmless
// no-op either way, but skipping it outright avoids spending the per-turn budget on tools with
// nothing to do.
const PYTHON_FILES_PROBE =
  "find . -name '*.py' -not -path '*/node_modules/*' -not -path '*/.venv/*' " +
  "-not -path '*/agent-work/*' -not -path '*/.ai-dev-workflow/*' -print -quit | grep -q .";
const PACKAGE_JSON_PROBE =
  "find . -maxdepth 3 -name package.json -not -path '*/node_modules/*' -print -quit | grep -q .";
// Probed once: formatting adds no .py or package.json. Worst case, every call at its cap: the
// repo-root lookup's 2 s, two 10 s probes, four 60 s tools and the 20 s helper -- 282 s, inside the
// Stop entry's 300 s.
const hasPython = fileExistsMatching(PYTHON_FILES_PROBE);
const hasPackageJson = fileExistsMatching(PACKAGE_JSON_PROBE);

if (hasPython && !TESTS_ONLY) {
  runIgnoringFailure("ruff format .");
}
if (hasPackageJson && !TESTS_ONLY && existsSync(`${cwd}/node_modules/.bin/prettier`)) {
  // --ignore-unknown: a monorepo with mixed file types (Python + TS) must not fail the whole
  // command on a file type prettier has no parser for. The negated patterns keep it off the
  // generated design/tokens.css and its app copies: those must stay byte-identical to what the
  // platform rendered, and prettier lowercases hex colors.
  runIgnoringFailure("node_modules/.bin/prettier --write --ignore-unknown . '!**/design/tokens.css' '!**/design/assets/**'");
}

// --- SAST: bandit + eslint-security, blocked+reported (needs the model's own judgment) ---------
let banditJson = null;
if (hasPython) {
  try {
    execSync("rm -f agent-work/bandit.json", { cwd, shell: "/bin/bash" });
    // Command sourced from quick_scan.py's own BANDIT_COMMAND at hook-write time -- kept as a
    // literal string here (not read from the Python file) since this is a shell command, not
    // JSON; the drift guard is quick_scan.py's own _demo(), which asserts THIS string equals
    // repo_scan.py's live ToolSpec.command every time that self-check runs.
    execSync(
      "bandit -r . -f json -o agent-work/bandit.json -s B101 " +
        "-x './node_modules,./.venv,./apps/*/.venv,./venv/,./agent-work,./.ai-dev-workflow' --ignore-nosec --ini /dev/null --exit-zero",
      { cwd, shell: "/bin/bash", timeout: TOOL_TIMEOUT_MS, stdio: "ignore" },
    );
    banditJson = readFileSync(`${cwd}/agent-work/bandit.json`, "utf8");
  } catch {
    banditJson = null; // tool missing/errored/timed out -- fail open on this tool only
    reportFailOpen(HOOK_NAME, stage, "bandit unavailable, errored, or timed out", cwd);
  }
}

let eslintJson = null;
if (hasPackageJson && existsSync("/opt/ratifyr/codescan/lint/node_modules/eslint/bin/eslint.js")) {
  try {
    execSync("rm -f agent-work/eslint.json", { cwd, shell: "/bin/bash" });
    execSync(
      "/usr/local/bin/node /opt/ratifyr/codescan/lint/node_modules/eslint/bin/eslint.js --no-config-lookup " +
        "--config /opt/ratifyr/codescan/lint/eslint.config.mjs --no-error-on-unmatched-pattern --no-inline-config " +
        "-f json -o agent-work/eslint.json . || true",
      { cwd, shell: "/bin/bash", timeout: TOOL_TIMEOUT_MS, stdio: "ignore" },
    );
    eslintJson = readFileSync(`${cwd}/agent-work/eslint.json`, "utf8");
  } catch {
    eslintJson = null; // tool missing/errored/timed out -- fail open on this tool only
    reportFailOpen(HOOK_NAME, stage, "eslint-security unavailable, errored, or timed out", cwd);
  }
}

if (banditJson === null && eslintJson === null) process.exit(0); // nothing ran -- nothing to report

const result =
  runPyCheck(HOOK_NAME, stage, cwd, "/opt/aidw-hooks/quick_scan.py", { bandit_json: banditJson, eslint_json: eslintJson }) ??
  process.exit(0); // infra gap -- never a false rejection

// Relative to the repo, so a checkout directory named "tests" doesn't make every path a test path.
const relPath = (f) => String(f).replace(cwd, "").replace(/^[./\\]+/, "");
// ac-to-tests: only this run's own writes (changed since the baseline + untracked) -- a pre-existing
// test file may be one the stage must not edit. No baseline, or git failing: every test path.
let ownWrites = null;
if (TESTS_ONLY && BASELINE) {
  try {
    const out = execSync(`git diff --name-only ${BASELINE} -- . && git ls-files --others --exclude-standard`, {
      cwd, shell: "/bin/bash", encoding: "utf8", timeout: 10_000, stdio: ["ignore", "pipe", "ignore"],
    });
    ownWrites = new Set(out.split("\n").map((l) => l.trim()).filter(Boolean));
  } catch {
    reportFailOpen(HOOK_NAME, stage, "changed-paths listing failed -- scoping to every test file", cwd);
  }
}
const findings = (result.findings || []).filter((f) => {
  if (!TESTS_ONLY) return true;
  const p = relPath(f.file);
  return IS_TEST_PATH.test(p) && (ownWrites === null || ownWrites.has(p));
});
if (findings.length === 0) process.exit(0);

const named = findings
  .slice(0, 8)
  .map((f) => `${f.file}${f.line ? ":" + f.line : ""} [${f.tool} ${f.rule_id}, ${f.severity}] ${f.message}`)
  .join("\n  - ") + (findings.length > 8 ? `\n  - and ${findings.length - 8} more` : "");

process.stderr.write(
  `${findings.length} fast SAST finding(s) found in the code you just wrote -- fix them now, in ` +
    "this same turn, instead of leaving them for remediation to catch a stage later:\n" +
    `  - ${named}\n${FINAL_JSON_LINE}\n`,
);
process.exit(2);
