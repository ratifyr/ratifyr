#!/usr/bin/env node
// Stop hook: replays the committed coverage-commands.json contract (when one exists) against the
// real threshold, AND checks per-AC test DEPTH the same way test_coverage_gate.check_ac_depth does,
// all in the SAME turn the draft wrote the code, instead of waiting a full draft->audit->verify
// round-trip for gates/test_coverage_gate.py's deterministic_verify (verify_coverage) to report the
// same gap. Both shortfalls, when both exist, go out in ONE nudge.
//
// The two halves are independent (ruling P34c). Depth is static -- it reads only the test files --
// so it runs on every minimal-code-to-green turn, contract or not. It used to run only after the
// replay passed, and on a greenfield first lap the PLATFORM writes the contract only at verify:
// observed live, the hook exited in 113 ms at "no contract" and a 1-test-below-the-browser-layer
// shortfall waited a full lap for the verify gate.
//
// Root-caused 2026-09-21 (income-investor session f0fef8ba, minimal-code-to-green): the large
// majority of this stage's redraft cycles were triggered by verify_coverage's contract replay --
// a 100% deterministic, non-LLM check -- finding a line/branch percentage shortfall that the draft
// could have found and fixed itself before ever ending its turn. Each cycle that fails this way
// costs a full fresh audit session (reads the whole diff) plus a fresh draft session (rediscovers
// context the just-ended turn already had), for something this hook can catch inline.
//
// WHY A PYTHON SUBPROCESS, NOT A JS PORT: the artifact-parsing and threshold/merge arithmetic
// already live in gates/coverage_parsing.py -- extracted 2026-09-21 from test_coverage_gate.py
// specifically so this hook (and check-test-quality-stop.mjs's own sibling extraction one day
// earlier) could shell out to the REAL implementation instead of a second, independently-drifting
// JavaScript copy. That module needs only `defusedxml` beyond the stdlib (baked into this image
// via Dockerfile's DEFUSEDXML_VERSION specifically for this hook) and ships to
// /opt/aidw-hooks/coverage_parsing.py unmodified; this hook's only job is replaying the contract's
// own commands, handing the resulting artifacts to it on stdin, and reporting what comes back on
// stdout. See that module's own docstring for the full reasoning.
//
// PROVIDER-AGNOSTIC BY THE SAME MECHANISM AS check-test-quality-stop.mjs: gated on
// AIDW_STAGE=minimal-code-to-green (set unconditionally for every stage/role on both Claude Code
// and Copilot CLI -- see that hook's own comment for the confirmed-identical wiring). Scoped
// deliberately: test_coverage_gate's verify_coverage is wired into deterministic_verify for
// minimal-code-to-green ONLY (graph.py's make_verify_node registration), so firing this hook on
// any other stage would replay a contract that stage's own gate never checks.
//
// A BROKEN ENTRY BLOCKS, THE SAME AS AT THE GATE (2026-10-16): the contract counts only if every
// entry's command exits 0 and leaves a fresh, parseable artifact at its declared path, and a rate
// is never computed from the entries that did -- coverage_parsing.judge_entry is that rule for both
// sides, so the draft hears "this entry is broken" in its own turn, with the same message verify
// would give (found live on angular-dotnet: the root `dotnet test` entry's artifact was never at
// its declared path, and this hook and the gate both measured the vitest half alone). The hook
// deletes each artifact before its run, so whatever is there afterwards is fresh.
//
// ONE BUILD AT A TIME (tree_build_lock.py): each replayed command holds the sandbox's tree-build
// lock, as the platform's own builds and tests do, so a background scan's `dotnet build` never
// rewrites bin/obj under it. The wait is short (LOCK_WAIT_SECONDS, inside REPLAY_TIMEOUT_MS); a
// wait that runs out means the command never ran, and the hook fails open on it.
//
// FAILS OPEN on what it cannot judge, each half on its own (a replay gap never skips the depth
// check): no contract file yet, a contract whose entries fail validation (the gate's loader
// rejects the same and re-discovers; one that does not parse at all blocks, named), a command that
// outruns this hook's own REPLAY_TIMEOUT_MS (the gate gives it far longer) or never gets the lock,
// a python helper failure
// -- and the gate's one re-discovery case (coverage_parsing's `rediscover`: no entry clean, none
// `fixable`), so the hook never blocks on a contract the gate would re-discover rather than fail.
//
// OPT-IN RE-NUDGE (R3, lib/renudge.mjs), depth only: the first Stop blocks on either half as above
// but records only the depth findings; an active Stop skips the coverage replay (it runs the
// contract's commands, which have side effects) and blocks once more only on a depth finding this
// turn has not seen. Finding key: `<kind>:<AC id>`, kind being test_quality_checks.ac_depth_report's
// own tag (below-browser, fiat, absence-first, padding, near-duplicate).
import { readFileSync, rmSync } from "node:fs";
import { spawnSync } from "node:child_process";
import { posix } from "node:path";
import { pyHelper } from "./lib/py-helper.mjs";
import { reportFailOpen } from "./lib/report-fail-open.mjs";
import { repoRoot } from "./lib/repo-root.mjs";
import { decide, FINAL_JSON_LINE } from "./lib/renudge.mjs";
import { readModelJson } from "./lib/model-json.mjs";
import { renudgeInput, runPyCheck, runPyCheckOnFiles } from "./lib/stop-hook.mjs";
import { listPerAcTestFiles } from "./lib/test-listing.mjs";

const HOOK_NAME = "check-coverage-stop";
// Next to this hook in the image (/opt/aidw-hooks/); the agent/src source in a checkout (node tests).
const helper = (name) => pyHelper(name, import.meta.url);
const stage = process.env.AIDW_STAGE || "unknown";

if (process.env.AIDW_STAGE !== "minimal-code-to-green") process.exit(0);

const COVERAGE_COMMANDS_PATH =
  process.env.AIDW_COVERAGE_COMMANDS_PATH || ".ai-dev-workflow/coverage-commands.json";
const MIN_COVERAGE_PERCENT = parseFloat(process.env.MIN_COVERAGE_PERCENT || "95.0");
const CONTRACT_FORMATS = new Set(["cobertura", "istanbul-json-summary"]);
// The platform's names snapshot (app_config.SNAPSHOT_PATH): a protocol fact, written at this path.
const CONFIG_NAMES_SNAPSHOT = "agent-work/config-names.json";

// Per-command ceiling for this hook's OWN replay -- deliberately shorter than
// TEST_COVERAGE_REPLAY_TIMEOUT_SECONDS' full 600s default budget (the real gate's own replay):
// this hook can fire on every turn-end attempt, not just once, so a single hung command must not
// cost minutes every single time. A command that needs longer than this reliably fails here and
// falls through to fail-open, same as any other infra gap -- the real gate still gets the full
// budget on its own turn. Kept well under the Stop hook's own 300s timeout (managed-settings.json/
// copilot/config.json) so a two-entry contract (backend + frontend) has headroom to finish even if
// one command runs close to this ceiling.
const REPLAY_TIMEOUT_MS = 120_000;
// The sandbox's tree-build lock, exactly as tree_build_lock.py takes it (its self-check pins these
// three): image facts, not tunables. Every taker is the agent uid, this hook included.
const FLOCK = "/usr/bin/flock";
const TREE_BUILD_LOCK = "/tmp/aidw-tree-build.lock";
const LOCK_WAIT_EXCEEDED_EXIT = 75;
// How long one replayed command waits for that lock. It counts against REPLAY_TIMEOUT_MS: a
// background build that holds the lock this long costs one fail-open turn, never a block.
const LOCK_WAIT_SECONDS = 60;

const input = renudgeInput(HOOK_NAME, stage);
const cwd = repoRoot(input);

const active = Boolean(input.stop_hook_active);
const coverage = active ? null : coverageProblem();
const depth = depthProblem();
// Every depth finding is one test_coverage_gate.check_ac_depth rejects: a kept one uses the one re-nudge.
const verdict = decide(HOOK_NAME, input, depth ? depth.findings : [], { gateBacked: depth ? depth.findings : [] });
if (active ? verdict === "allow" : !(coverage || depth)) process.exit(0);
process.stderr.write([coverage, depth?.text].filter(Boolean).join("\n\n") + `\n${FINAL_JSON_LINE}\n`);
process.exit(2);

// The coverage half: the nudge text, or null when there is no contract yet, a gap fails open, or
// coverage clears the bar.
function coverageProblem() {
  const entries = contractEntries();
  if (!Array.isArray(entries)) return entries; // the parse-error nudge, or null

  // A shell, not an argv, is deliberate and safe for entry.command: it is a real shell command
  // ("cd apps/web && npx vitest run --coverage"), not expressible as one executable + an argv
  // array, and it was authored by THIS SAME agent's own prior turn into its own contract file --
  // not external/user input crossing a trust boundary. It runs at the exact same trust level as
  // every Bash tool call this agent's own turn already makes in this sandbox, and mirrors
  // test_coverage_gate.py's own host-side `_replay_coverage_contract`, which shell-executes this
  // identical string via `provider.exec_in_sandbox`.
  //
  // Each entry's facts for coverage_parsing.judge_entry: its exit code, its artifact's content, and
  // when that is missing, any same-named file this run wrote elsewhere under the entry's root.
  const replayed = [];
  for (const entry of entries) {
    const record = replayEntry(entry);
    if (record === null) return null;
    replayed.push(record);
  }

  const result = judgeReplayed(replayed);
  return result === null ? null : verdictText(result);
}

// The contract's replayable entries; the nudge text when it does not parse; null when there is
// nothing to replay (no contract yet, an empty one, or one whose entries fail validation).
function contractEntries() {
  // The model edits this contract (lib/model-json.mjs): one that won't parse is named, never read as
  // no contract. Absent (none established yet) or unreadable (logged): nothing to replay.
  const { doc: contract, error } = readModelJson(HOOK_NAME, stage, cwd, COVERAGE_COMMANDS_PATH);
  if (error) {
    return `${error} -- the gate cannot replay a contract that does not parse. Fix it now, in this same turn, before finishing.`;
  }
  if (contract === undefined) return null;

  const rawEntries = Array.isArray(contract?.entries) ? contract.entries : [];
  const entries = rawEntries.filter(isValidEntry);
  // A contract that doesn't validate cleanly is not this hook's problem to diagnose -- same
  // fail-open reasoning as every other ambiguous case here. Only report when entries were actually
  // dropped by validation (rawEntries.length > 0 but some/all didn't survive) -- a genuinely EMPTY
  // contract (rawEntries.length === 0) is routine early-stage state, not a failure.
  if (entries.length !== rawEntries.length) {
    reportFailOpen(HOOK_NAME, stage, "coverage-commands.json contract entries failed validation (bad command/artifact/format fields)", cwd);
    return null;
  }
  return entries.length === 0 ? null : entries;
}

// The judged replay's nudge text, or null when coverage clears the bar or the replay cannot say.
function verdictText(result) {
  const { line_rate: lineRate, branch_rate: branchRate, gaps = [], errors = [], rediscover = false } = result;

  if (rediscover) {
    // No entry clean and none says what to fix: every command exited 0 and left nothing. The gate
    // re-discovers this contract rather than failing it, so this hook agrees and stays out of it.
    reportFailOpen(HOOK_NAME, stage, "no coverage entry left a report anywhere -- the gate re-discovers this contract", cwd);
    return null;
  }

  if (errors.length > 0) return brokenContractText(errors);

  // Nothing was handed over to judge -- not a verdict either way.
  if (lineRate === null || branchRate === null) {
    reportFailOpen(HOOK_NAME, stage, "coverage contract replay produced no usable line/branch rate", cwd);
    return null;
  }

  if (lineRate >= MIN_COVERAGE_PERCENT && branchRate >= MIN_COVERAGE_PERCENT) return null;
  return belowThresholdText(lineRate, branchRate, gaps);
}

// A contract entry the hook can replay: a command, a relative artifact path inside the repo, and a
// format the parser reads.
function isValidEntry(e) {
  return Boolean(
    e &&
      typeof e.command === "string" &&
      e.command.trim() &&
      typeof e.artifact === "string" &&
      e.artifact.trim() &&
      !e.artifact.startsWith("/") &&
      !e.artifact.split("/").includes("..") &&
      CONTRACT_FORMATS.has(e.format),
  );
}

// One entry replayed: the facts coverage_parsing.judge_entry reads, or null when the hook fails open
// (logged) because the replay itself could not run.
function replayEntry(entry) {
  const root = (entry.root || "").trim() || ".";
  const startedSec = Math.floor(Date.now() / 1000);
  try {
    rmSync(`${cwd}/${entry.artifact}`, { force: true });
  } catch {
    reportFailOpen(HOOK_NAME, stage, `could not clear the previous artifact ${entry.artifact}`, cwd);
    return null;
  }
  // `cd <root> && <command>` from the repo root, exactly as the gate's replay runs it -- so a root
  // that doesn't exist is the entry's own non-zero exit, never a spawn failure read as a timeout.
  // Under the tree-build lock: -o, so a daemon the command leaves running never keeps it held.
  const run = spawnSync(
    FLOCK,
    ["-o", "-w", String(LOCK_WAIT_SECONDS), "-E", String(LOCK_WAIT_EXCEEDED_EXIT), TREE_BUILD_LOCK,
      "/bin/bash", "-c", `cd ${shQuote(root)} && ${entry.command}`],
    { cwd, timeout: REPLAY_TIMEOUT_MS, stdio: "ignore" },
  );
  if (run.error || run.signal) {
    // This hook's own time budget (or a spawn failure), not a verdict on the entry.
    reportFailOpen(HOOK_NAME, stage, `coverage command did not finish within the hook's budget: ${entry.command}`, cwd);
    return null;
  }
  if (run.status === LOCK_WAIT_EXCEEDED_EXIT) {
    // Another platform build held the lock past LOCK_WAIT_SECONDS: the command never ran, and a
    // later entry would wait as long. Not a verdict on the contract -- the gate measures it.
    reportFailOpen(HOOK_NAME, stage, `another build held the sandbox's build lock for ${LOCK_WAIT_SECONDS}s, so this never ran: ${entry.command}`, cwd);
    return null;
  }
  let content = null;
  try {
    content = readFileSync(`${cwd}/${entry.artifact}`, "utf8");
  } catch {
    // missing -- judged below
  }
  const elsewhere = content === null ? freshNamesakes(root, entry.artifact, startedSec) : [];
  // When exactly one fresh same-named file turned up, read it and hand its content to judge_entry
  // (found_content): a tool that writes to a run-varying path (dotnet's XPlat TestResults/<guid>/,
  // coverlet a per-project dir) is then judged on the file it really wrote, matching the gate's
  // host-side _judge_entries exactly.
  let foundContent = null;
  if (elsewhere.length === 1) {
    try { foundContent = readFileSync(`${cwd}/${elsewhere[0]}`, "utf8"); } catch { /* unreadable -- judged below */ }
  }
  return {
    root: entry.root || "", command: entry.command, artifact: entry.artifact, format: entry.format,
    exit_code: run.status, content,
    found_elsewhere: elsewhere, found_content: foundContent,
  };
}

// coverage_parsing.py's verdict over the replayed entries, or null when the helper itself failed
// (logged) -- an infra gap, never a false rejection.
function judgeReplayed(replayed) {
  return runPyCheck(HOOK_NAME, stage, cwd, helper("coverage_parsing.py"), { entries: replayed }) ?? null;
}

// The nudge for a contract with a broken entry.
function brokenContractText(errors) {
  const blank = blankTaggedSettings();
  return (
    "The coverage contract does not replay cleanly -- the deterministic gate measures nothing " +
    "from a contract with a broken entry and will fail verify the same way. Fix each entry now, " +
    "in this same turn, before finishing (its command, or its artifact path to where the tool " +
    `really writes):\n  - ${errors.join("\n  - ")}` +
    (blank.length
      ? `\n\nTests tagged [config:NAME] for a blank or unconfirmed setting (${blank.join(", ")}) are expected to ` +
        "fail until a person gives it a value -- the platform reports them as waiting on config. Such a test " +
        "may fail or skip itself while the value is missing; leave it, and never weaken, stub or fake an " +
        "assertion, filter it out or `|| true` it, or change a command to hide it. Fix only the other failures."
      : "")
  );
}

// The nudge for coverage below the bar, naming the first eight files under it.
function belowThresholdText(lineRate, branchRate, gaps) {
  const named = gaps
    .slice(0, 8)
    .map((g) => `${g.file} (line ${g.line_rate.toFixed(1)}%, branch ${g.branch_rate.toFixed(1)}%)`)
    .join("; ") + (gaps.length > 8 ? `; and ${gaps.length - 8} more` : "");
  return (
    `Coverage ${lineRate.toFixed(1)}%/${branchRate.toFixed(1)}% (line/branch) is below the ` +
    `${MIN_COVERAGE_PERCENT}% threshold the deterministic gate will enforce at verify time -- ` +
    "close this now, in this same turn, before finishing. Files below threshold: " +
    `${named || "(see full gate output)"}`
  );
}

// Spec 2026-10-21 Goal 8: the settings a `[config:NAME]` tag in the tree names that a test run gets no
// value for (a secret, an unconfirmed AI-proposed value, a blank one), per the platform's names
// snapshot (CONFIG_NAMES_SNAPSHOT) -- config_names.py's own tag rule and reading (--blank-tags), never
// a JS copy. [] on any gap (no tag anywhere, no snapshot, a helper failure): the nudge then reads
// exactly as before.
function blankTaggedSettings() {
  const grep = spawnSync("git", ["-c", "core.quotePath=false", "grep", "--untracked", "-I", "-l", "-F", "-e", "[config:"], {
    cwd, encoding: "utf8", timeout: 20000, stdio: ["ignore", "pipe", "ignore"],
  });
  const paths = grep.status === 0 ? (grep.stdout || "").split("\n").map((p) => p.trim()).filter(Boolean) : [];
  if (paths.length === 0) return [];
  const proc = spawnSync("python3", [helper("config_names.py"), "--blank-tags", CONFIG_NAMES_SNAPSHOT, ...paths], {
    cwd, encoding: "utf8", timeout: 20000,
  });
  try {
    const names = proc.status === 0 ? JSON.parse(proc.stdout) : [];
    return Array.isArray(names) ? names.filter((n) => typeof n === "string") : [];
  } catch {
    return [];
  }
}

// POSIX single-quoting, as the gate's shlex.quote does for the same `cd`.
function shQuote(s) {
  return `'${s.replace(/'/g, "'\\''")}'`;
}

// Files named like `artifact` this run (mtime >= startedSec) wrote under `root`, repo-relative --
// the same search as test_coverage_gate._fresh_namesakes, so the hint matches verify's. Best-effort.
function freshNamesakes(root, artifact, startedSec) {
  // stdout even on a non-zero exit: one unreadable directory must not hide every match.
  const { stdout } = spawnSync(
    "find",
    [root, "(", "-name", "node_modules", "-o", "-name", ".git", ")", "-prune", "-o", "-type", "f",
      "-name", posix.basename(artifact), "-newermt", `@${Math.max(startedSec - 1, 0)}`, "-print"],
    { cwd, encoding: "utf8", stdio: ["ignore", "pipe", "ignore"] },
  );
  return (stdout || "").split("\n").map((p) => p.trim().replace(/^\.\//, "")).filter((p) => p && p !== artifact);
}

// The depth half: per-AC test DEPTH the same way test_coverage_gate.check_ac_depth does. Static --
// it reads only the test files -- so it runs whether or not a contract exists. Same fail-open
// posture as the coverage half: a python/infra gap here is never a false rejection, only a
// genuinely parsed shortfall is. Returns {text, findings} (the re-nudge keys), or null.
function depthProblem() {
  // The same union check-test-quality-stop.mjs reads (lib/test-listing.mjs, ruling R4): the first
  // 60 test files plus every one naming an AC.
  let testPaths = [];
  try {
    testPaths = listPerAcTestFiles(cwd);
  } catch {
    reportFailOpen(HOOK_NAME, stage, "git ls-files unavailable, failed or timed out (not a repo?)", cwd);
    return null; // git not available, or a listing past its limit -- fail open
  }

  // No test files found, none that reads (a race with an in-flight write -- not this hook's problem
  // to report), or an infra gap (logged, never a false rejection): nothing to check depth on.
  const qualityResult = runPyCheckOnFiles(HOOK_NAME, stage, cwd, helper("test_quality_checks.py"), testPaths, {
    note: " (AC depth check)",
  });
  if (!qualityResult) return null;

  const acDepth = qualityResult.ac_depth || {};
  const shortAcIds = Object.keys(acDepth).sort();
  if (shortAcIds.length === 0) return null;

  const acLines = shortAcIds
    .slice(0, 6)
    .map((ac) => `${ac}: ${acDepth[ac].shortfalls.join("; ")}`)
    .join("\n  - ") + (shortAcIds.length > 6 ? `\n  - and ${shortAcIds.length - 6} more AC(s)` : "");
  return {
    text:
      `${shortAcIds.length} acceptance criteria have test-depth shortfalls the deterministic gate ` +
      "will reject at verify time -- close them now, in this same turn, before finishing:\n" +
      `  - ${acLines}`,
    findings: shortAcIds.flatMap((ac) => (acDepth[ac].kinds || []).map((kind) => `${kind}:${ac}`)),
  };
}
