#!/usr/bin/env node
// Stop hook: the code stage's same-turn copy of test_coverage_gate's `code.wireframe_testids` --
// every data-testid the approved wireframe of a screen this ticket changes declares must appear,
// literally, in the application's source before the minimal-code-to-green turn ends. Live, a
// wireframe element the code never built was only caught by adversarial-compliance, which cost a
// polish lap and then a broken unit test; this catches it while the draft still holds the context.
//
// WHY A PYTHON SUBPROCESS, NOT A JS PORT: gates/wireframe_testid_checks.py is the ONE implementation
// (byte-identical staged copy beside this hook in /opt/aidw-hooks/, with the two siblings it
// imports) -- the same testid extraction, "touched this ticket" trigger set (touched_ac_ids, needing
// AIDW_RUN_ID), quoted-literal match and application-source filter the gate uses. This hook only
// gathers data: two calls, one for the required testids, one for the ones the `git grep` candidate
// files don't hold.
//
// It reads the committed approved plan/spec copies; the gate reads the same content from
// checkpointed state. FAILS OPEN on anything ambiguous (no run id, unreadable files, no python) --
// the gate stays authoritative. Each call is capped (CALL_TIMEOUT_MS, GREP_TIMEOUT_MS) so the three
// together stay inside the Stop entry's 30 s: a hook Claude Code kills mid-run can't report.
//
// OPT-IN RE-NUDGE (R3, lib/renudge.mjs): an active Stop re-runs the check and blocks once more only
// on a finding this turn has not seen. Finding key: `missing-testid:<wireframe path> :: <testid>`.
import { execFileSync } from "node:child_process";
import { pyHelper } from "./lib/py-helper.mjs";
import { reportFailOpen } from "./lib/report-fail-open.mjs";
import { repoRoot } from "./lib/repo-root.mjs";
import { decide, FINAL_JSON_LINE } from "./lib/renudge.mjs";
import { readRepoFiles, readRepoJson, renudgeInput, runPyCheck } from "./lib/stop-hook.mjs";

const HOOK_NAME = "check-wireframe-testids-stop";
const stage = process.env.AIDW_STAGE || "unknown";

if (stage !== "minimal-code-to-green") process.exit(0);

const PLAN_APPROVED_PATH = ".ai-dev-workflow/04-plan.approved.json";
const SPECIFICATION_APPROVED_PATH = ".ai-dev-workflow/03-specification.approved.json";
const LEDGER_PATH = ".ai-dev-workflow/spec/ledger.json";
// Next to this hook: /opt/aidw-hooks/ in the image, the mirrored copy in a checkout (node tests).
const HELPER = pyHelper("wireframe_testid_checks.py", import.meta.url);
const CALL_TIMEOUT_MS = 10_000;
const GREP_TIMEOUT_MS = 5_000;

const input = renudgeInput(HOOK_NAME, stage);
const cwd = repoRoot(input);
const runId = process.env.AIDW_RUN_ID || null;
if (!runId) process.exit(0); // no run id, no "touched this ticket" set -- the gate still checks

const readJson = (relPath) => readRepoJson(HOOK_NAME, stage, cwd, relPath);

/** One --check-hook call; undefined (after reporting the fail-open) when it can't answer. */
const check = (payload) => runPyCheck(HOOK_NAME, stage, cwd, HELPER, payload, { timeout: CALL_TIMEOUT_MS, failure: "usable" });

const plan = readJson(PLAN_APPROVED_PATH);
const raw = plan?.wireframes; // WireframePresence {status, values, reason}, or a legacy bare list
const wireframes = [raw, raw?.values].find(Array.isArray) ?? [];
if (wireframes.length === 0) process.exit(0); // no approved wireframes -- nothing to render

const ledger = readJson(LEDGER_PATH);
const spec = readJson(SPECIFICATION_APPROVED_PATH);
const first = check({
  wireframes,
  ledger_entries: Array.isArray(ledger?.entries) ? ledger.entries : [],
  run_id: runId,
  bug_affected_ac_ids: Array.isArray(spec?.bug_affected_ac_ids) ? spec.bug_affected_ac_ids : [],
});
if (!first) process.exit(0);
const required = Object.fromEntries(Object.entries(first.required || {}).filter(([, ids]) => ids.length > 0));
const testids = [...new Set(Object.values(required).flat())];
if (testids.length === 0) process.exit(0); // no touched screen names an element

// Candidate files: tracked + untracked (not ignored) files holding any of the values. The helper
// drops tests, .ai-dev-workflow/ and non-source files itself, exactly as the gate does.
let candidates = [];
try {
  const out = execFileSync(
    "git",
    ["grep", "-l", "-I", "-F", "--untracked", ...testids.flatMap((t) => ["-e", t])],
    { cwd, encoding: "utf8", stdio: ["ignore", "pipe", "ignore"], timeout: GREP_TIMEOUT_MS },
  );
  candidates = out.split("\n").map((l) => l.trim()).filter(Boolean);
} catch (err) {
  if (err?.status !== 1) {
    // 1 = no file holds any of them; anything else is git itself failing or timing out
    reportFailOpen(HOOK_NAME, stage, "git grep failed or timed out (not a repo?)", cwd);
    process.exit(0);
  }
}

const sourceTexts = readRepoFiles(cwd, candidates);

const second = check({ required, source_texts: sourceTexts });
if (!second) process.exit(0);
const missing = Object.entries(second.missing || {});
const wireframePath = (screen) => `.ai-dev-workflow/plan/wireframes/${screen}.html`;
const findings = missing.flatMap(([screen, ids]) => ids.map((id) => `missing-testid:${wireframePath(screen)} :: ${id}`));
if (decide(HOOK_NAME, input, findings) === "allow") process.exit(0);

process.stderr.write(
  "The approved wireframes of screens this ticket changes name elements your code never renders -- " +
    "the deterministic gate (code.wireframe_testids) will reject this. Render each one with exactly this " +
    "data-testid now, in this same turn (any element, any framework; the value must appear in the " +
    "application's source as a whole quoted string -- data-testid=\"note-row\", not an id-suffixed " +
    "`note-row-${id}` -- and not only in a test):\n" +
    missing.map(([screen, ids]) => `- ${screen} (${wireframePath(screen)}): ${ids.join(", ")}`).join("\n") +
    `\n${FINAL_JSON_LINE}\n`,
);
process.exit(2);
