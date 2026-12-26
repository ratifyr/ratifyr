#!/usr/bin/env node
// Stop hook: catches fiat-failure stubs, absence-only tests, and near-duplicate test bodies in the
// SAME turn that wrote them, instead of waiting a full draft->audit->verify round-trip for
// gates/ac_coverage_gate.py's deterministic_verify (verify_ac_to_tests) to report the same thing.
//
// Root-caused 2026-09-19 (income-investor session f0fef8ba, ac-to-tests cycle 3): the audit turn
// found 0 findings of its own, yet the deterministic gate still rejected on a near-duplicate pair
// the audit never looked for -- US-0013.4's boundary-accepts test and its reject-above-100% sibling
// shared the same arrange/act/assert shape. The gate is right to reject that (a model asked to
// judge its own test suite for redundancy under time pressure reliably misses it), but paying for
// that with a full extra lap is exactly what this file exists to avoid.
//
// WHY A PYTHON SUBPROCESS, NOT A JS PORT: the near-duplicate/absence-only/fiat-stub logic already
// lives in gates/test_quality_checks.py -- extracted 2026-09-19 from ac_coverage_gate.py
// specifically so this hook could shell out to the REAL implementation instead of a second,
// independently-drifting JavaScript copy (the question that prompted the extraction: "why can't
// the hook invoke the same python script that the verification step uses?"). That module is pure
// stdlib (re/difflib only) and ships to /opt/aidw-hooks/test_quality_checks.py unmodified; this
// hook's only job is finding the test files, handing their contents to it on stdin, and reporting
// what comes back on stdout. See that module's own docstring for the full reasoning.
//
// PROVIDER-AGNOSTIC BY THE SAME MECHANISM AS require-skills-stop.mjs, NOT BY FILE EXISTENCE alone:
// gated on AIDW_STAGE=ac-to-tests (claude_chat_model.py's/copilot_chat_model.py's shared
// `_stage_env_prefix`, set unconditionally for every stage/role on BOTH CLIs -- confirmed identical
// wiring for Claude Code and GitHub Copilot CLI, same as every other AIDW_-gated hook here). Scoped
// deliberately, unlike check-plan-schema-stop.mjs's/check-plan-citations-stop.mjs's file-existence
// gating: ac_coverage_gate's near-duplicate/absence-only/fiat-stub checks are wired into
// deterministic_verify for the ac-to-tests stage ONLY (graph.py's make_verify_node registration),
// so firing this hook on any other stage would be the exact "hook fires outside the one turn its
// own logic is scoped to" bug that check-citation-drop-stop.mjs was fixed for on the same day.
//
// The test files come from lib/test-listing.mjs (ruling R4): the union of the first 60 and every
// file naming an AC, the same set ac_coverage_gate.py reads -- this hook is a same-turn NUDGE, not
// the authoritative gate, so scanning the identical file set means a pass here reliably predicts a
// pass there. Like the gate's file-level lint (ruling C7), the unscoped checks (fiat stubs,
// absence-first, near-duplicates) report only on the first 60; ac_depth counts the whole union.
// Catch-all throws are this hook's alone (no gate checks them, the audit does), so they report on
// the test files this run touched instead, wherever those sit in the listing.
//
// OPT-IN RE-NUDGE (R3, lib/renudge.mjs): an active Stop re-runs the check and blocks once more only
// on a finding this turn has not seen. Finding keys: `fiat:<label>`, `catch-all-throw:<label>`,
// `absence-first:<label>`, `near-duplicate:<the duplicate's label>` and `padding:<AC id>`, where a
// label is the helper's own `<path> :: <declaration line>`.
import { execSync } from "node:child_process";
import { pyHelper } from "./lib/py-helper.mjs";
import { reportFailOpen } from "./lib/report-fail-open.mjs";
import { repoRoot } from "./lib/repo-root.mjs";
import { decide, FINAL_JSON_LINE } from "./lib/renudge.mjs";
import { renudgeInput, runPyCheckOnFiles } from "./lib/stop-hook.mjs";
import { LINT_LISTING_CAP, listPerAcTestFiles } from "./lib/test-listing.mjs";

const HOOK_NAME = "check-test-quality-stop";
// Next to this hook: /opt/aidw-hooks/ in the image, the mirrored copy in a checkout (node tests).
const HELPER = pyHelper("test_quality_checks.py", import.meta.url);
const stage = process.env.AIDW_STAGE || "unknown";
// The touched-paths listing's own limit (catch-all scoping, below): with the repo-root lookup's 2 s,
// the listing's 8 s and the helper's 17 s the worst case is 29 s, inside the Stop entry's 30 s.
// Hook constants, not settings.
const CHANGED_PATHS_TIMEOUT_MS = 2000;
const HELPER_TIMEOUT_MS = 17_000;

if (process.env.AIDW_STAGE !== "ac-to-tests") process.exit(0);

const input = renudgeInput(HOOK_NAME, stage);
const cwd = repoRoot(input);

let testPaths = [];
try {
  testPaths = listPerAcTestFiles(cwd);
} catch {
  reportFailOpen(HOOK_NAME, stage, "git ls-files unavailable, failed or timed out (not a repo?)", cwd);
  process.exit(0); // git not available / not a repo yet / a listing past its limit -- fail open
}

// No tests written yet this turn, none that reads (a race with the model's own in-flight write, or a
// path `git ls-files` listed that changed between listing and reading -- not this hook's problem to
// report), or an infra gap (logged, never a false rejection): nothing to check.
const result = runPyCheckOnFiles(HOOK_NAME, stage, cwd, HELPER, testPaths, { timeout: HELPER_TIMEOUT_MS }) ?? process.exit(0);

const { ac_depth: acDepth = {} } = result;
// The unscoped kinds, kept to tests in the listing's first 60 (C7). Exact, not an approximation of
// a run over those files alone: they come first in the helper's input, and a near-duplicate is only
// ever reported against an EARLIER test of its group. A label is `<path> :: <declaration line>`.
const lintPaths = new Set(testPaths.slice(0, LINT_LISTING_CAP));
const inLint = (label) => lintPaths.has(label.slice(0, label.indexOf(" :: ")));
const absenceOnly = (result.absence_only || []).filter(inLint);
const fiatStubs = (result.fiat_stubs || []).filter(inLint);
const duplicates = (result.duplicates || []).filter(([dup]) => inLint(dup));
// Catch-all throws: only in test files this run touched. No gate backs this nudge, so a brownfield
// repo's own committed `toThrow()` would block every turn and push the model into tests it doesn't
// own. Touched = untracked, or changed since AIDW_BASELINE_COMMIT (check-ac-residue-stop.mjs's
// changed-paths set; untracked only when no baseline was captured). Not the 60-file cap: that
// mirrors a gate's file set, and this set is already scoped. Listed only when there is a hit.
let catchAllThrows = result.catch_all_throws || [];
if (catchAllThrows.length > 0) {
  const rawBaseline = process.env.AIDW_BASELINE_COMMIT;
  const baseline = rawBaseline && /^[0-9a-f]{7,40}$/i.test(rawBaseline) ? rawBaseline : null;
  try {
    const touched = new Set(
      execSync(
        `${baseline ? "git diff --name-only " + baseline + " -- . && " : ""}git ls-files --others --exclude-standard`,
        { cwd, encoding: "utf8", shell: "/bin/bash", timeout: CHANGED_PATHS_TIMEOUT_MS, stdio: ["ignore", "pipe", "ignore"] },
      ).split("\n").map((l) => l.trim()).filter(Boolean),
    );
    catchAllThrows = catchAllThrows.filter((label) => touched.has(label.slice(0, label.indexOf(" :: "))));
  } catch {
    reportFailOpen(HOOK_NAME, stage, "changed-paths listing failed or timed out -- catch-all check skipped this turn", cwd);
    catchAllThrows = [];
  }
}

const problems = [];

// Named first and directly, same ordering as ac_coverage_gate.py's own problem list: fiat stubs
// are what a model reaches for when it wants RED without work, and letting them fall through to
// the near-duplicate check below produces feedback about similarity the model answers by
// re-wording messages forever instead of writing a real assertion.
if (fiatStubs.length > 0) {
  const named = fiatStubs.slice(0, 3).join("; ") + (fiatStubs.length > 3 ? `; and ${fiatStubs.length - 3} more` : "");
  problems.push(
    `${fiatStubs.length} test(s) fail by fiat (Assert.True(false) / Assert.Fail / ` +
      `expect(true).toBe(false) placeholder bodies): ${named} -- write the real arrange-act-assert ` +
      "against the not-yet-existing API instead; a compile or module-resolution failure is the " +
      "expected RED signal at this stage.",
  );
}

// A nudge only: the audit flags these and no gate does (ac_to_tests_draft.md already forbids them).
if (catchAllThrows.length > 0) {
  const named = catchAllThrows.slice(0, 3).join("; ") + (catchAllThrows.length > 3 ? `; and ${catchAllThrows.length - 3} more` : "");
  problems.push(
    `${catchAllThrows.length} test(s) accept ANY error (toThrow()/toThrowError() with no argument, ` +
      `Assert.ThrowsAny(Async)<Exception>, pytest.raises(Exception)): ${named} -- the scaffold's stubs ` +
      "throw, so these pass before the behavior exists and prove nothing about the criterion. Assert " +
      "WHICH error: its type or message, or the status/redirect the criterion names.",
  );
}

if (absenceOnly.length > 0) {
  const named = absenceOnly.slice(0, 3).join("; ") + (absenceOnly.length > 3 ? `; and ${absenceOnly.length - 3} more` : "");
  problems.push(
    `${absenceOnly.length} test(s) assert absence (toHaveCount(0), toHaveLength(0), .not.*, ` +
      "expect(...).resolves.toBeUndefined(), Assert.Null/False and friends) before any assertion " +
      `that something is present: ${named} -- an anchor that only comes AFTER the absence checks ` +
      "proves nothing about the state they ran against, and when nothing rendered or nothing was " +
      "called, every such " +
      "check is trivially true, so these pass against a blank screen (or a function that does " +
      "nothing) and would pass just as well if the app were entirely broken. Add a positive anchor " +
      "FIRST, matched to what the test drives: a browser/component test anchors on the page " +
      "(`await expect(page.getByTestId('...')).toBeVisible()` / a rendered element), while a unit " +
      "test of an API client/service/store anchors on the observable call or state.",
  );
}

if (duplicates.length > 0) {
  const named = duplicates
    .slice(0, 3)
    .map(([dup, orig]) => `'${dup}' duplicates '${orig}'`)
    .join("; ") + (duplicates.length > 3 ? `; and ${duplicates.length - 3} more` : "");
  problems.push(
    `${duplicates.length} test(s) are near-duplicate bodies of another test (same arrange/act ` +
      `shape, same assertion target): ${named} -- if the two tests have the SAME SHAPE and differ ` +
      "only in the inputs and expected values plugged into it, fold them into ONE table-driven " +
      "test that keeps every case and its exact expected value (it.each/test.each/describe.each " +
      "in JS/TS, xUnit [Theory]+[InlineData], NUnit [TestCase], pytest @pytest.mark.parametrize, " +
      "or a loop over cases calling test(...) once per case in Playwright). Only when they are " +
      "genuinely DIFFERENT BEHAVIORS, make the named duplicate assert a different observable " +
      "(status code, header, store/state value, error path), or test the same behavior at a " +
      "different layer (unit on the class + integration over HTTP). Rearranging the same assert " +
      "is still a duplicate. A table still counts as only ONE test toward this criterion's " +
      "below-the-browser-layer minimum -- if folding leaves it with fewer, keep a test of a " +
      "genuinely different behavior (an error path, a boundary) or at another layer alongside it.",
  );
}

// ac_depth (2026-09-21, run_all_checks) is per-AC scoped and its `shortfalls` list carries the
// distinct-assertion-per-AC anti-padding rule (3+ asserting tests for one criterion that all
// assert the same expression with a different literal) -- a check no OTHER field here surfaces:
// absence_only/fiat_stubs/duplicates above are unscoped across the whole file set, and duplicates
// only catches near-identical BODIES, not same-target-different-literal padding. Filtered to just
// that one shortfall kind, not forwarded wholesale: ac_depth also carries a "below the browser
// layer" count against the FULL (GREEN-phase, minimum 2) threshold, which does not apply at this
// RED-phase stage (MIN_NON_E2E_TESTS_PER_AC_RED allows 0) -- surfacing that one here would nag on
// every valid RED-phase suite. See run_all_checks' own docstring for why this field was computed
// but never read until now.
const paddingByAc = Object.entries(acDepth)
  .map(([ac, info]) => [ac, (info.shortfalls || []).filter((s) => s.includes("distinct assertion target"))])
  .filter(([, shortfalls]) => shortfalls.length > 0);
if (paddingByAc.length > 0) {
  const named = paddingByAc.map(([ac, shortfalls]) => `${ac}: ${shortfalls.join("; ")}`).join(" | ");
  problems.push(
    `these criteria pad their test count without adding real coverage (same assertion, different ` +
      `literal, counted as separate tests): ${named} -- make each additional test differ in what it ` +
      "ASSERTS, not just the value plugged into an identical check.",
  );
}

const findings = [
  ...fiatStubs.map((label) => `fiat:${label}`),
  ...catchAllThrows.map((label) => `catch-all-throw:${label}`),
  ...absenceOnly.map((label) => `absence-first:${label}`),
  ...duplicates.map(([dup]) => `near-duplicate:${dup}`),
  ...paddingByAc.map(([ac]) => `padding:${ac}`),
];
// Every kind but the catch-all throws is one ac_coverage_gate rejects (see the comments above).
const gateBacked = findings.filter((f) => !f.startsWith("catch-all-throw:"));
if (decide(HOOK_NAME, input, findings, { gateBacked }) === "allow") process.exit(0);

process.stderr.write(
  "The test suite has problems the deterministic ac-to-tests gate will reject at verify time -- " +
    "fix them now, in this same turn, before finishing:\n" +
    problems.map((p) => `- ${p}`).join("\n") +
    `\n${FINAL_JSON_LINE}\n`,
);
process.exit(2);
