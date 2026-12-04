#!/usr/bin/env node
// Stop hook: the code-writing turns' same-turn nudge to declare the config settings their code reads
// (design spec 2026-10-21, Goal 4). Every env name the changed or untracked source reads must be in
// the repo's config list -- the names snapshot agent-work/config-names.json, which
// app_config.prepare_app_env writes -- or declared this turn through `aidw-config declare` (lines in
// agent-work/config-declarations.jsonl, not yet harvested). The after-turn harvest
// (config_harvest.harvest) adds an undeclared read anyway, but with no purpose and no secret or
// required-at-startup flag the agent knew: this asks for them while the agent still knows.
//
// WHY A PYTHON SUBPROCESS, NOT A JS PORT: config_names.py (the byte-identical copy beside this hook in
// /opt/aidw-hooks/) holds the ONE set of read patterns and name rules the harvest uses too; its
// `--reads` lists the declarable names the given files read. It filters out what is never the
// agent's to declare -- reserved names, the platform's sign-in names and its test harness's
// (BASE_URL, E2E_*, the boot's own PORT and the like) -- and skips files under the shared skip dirs (CONFIG_READ_SKIP_DIRS: build
// output, installs, __tests__, ...), the ones the harvest never scans either.
//
// "Changed" = `git diff` against AIDW_BASELINE_COMMIT (the stage's start) -- or HEAD when it is unset
// -- plus untracked files: code that was there before is the harvest's ("found in existing code").
// Both agent-work/ files are the agent's own, so they are input here, never authority. FAILS OPEN on
// a missing or unreadable snapshot, git or python3.
//
// OPT-IN RE-NUDGE (R3, lib/renudge.mjs): an active Stop re-runs the check and blocks once more only
// on a name this turn has not seen. Finding key: `undeclared:<NAME>`.
import { readFileSync } from "node:fs";
import { spawnSync } from "node:child_process";
import { pyHelper } from "./lib/py-helper.mjs";
import { repoRoot } from "./lib/repo-root.mjs";
import { decide, FINAL_JSON_LINE } from "./lib/renudge.mjs";
import { failOpener, renudgeInput } from "./lib/stop-hook.mjs";

const HOOK_NAME = "check-config-declared-stop";
const stage = process.env.AIDW_STAGE || "unknown";
// graph.CONFIG_HARVEST_STAGES plus e2e (its fixer's turns); graph's self-check pins this list to it.
const STAGES = new Set(["ac-to-tests", "minimal-code-to-green", "remediation", "adversarial-compliance", "test-hardening", "report-fix", "e2e"]);

if (!STAGES.has(stage)) process.exit(0);
// A turn whose tool grant has no shell (claude_chat_model/copilot_chat_model set AIDW_SHELL=0 from the
// same grant as --tools) cannot run `aidw-config declare`: never ask it to. The after-turn harvest
// records what its code reads. Unset (an older caller) keeps the nudge.
if (process.env.AIDW_SHELL === "0") process.exit(0);

const SNAPSHOT = "agent-work/config-names.json";
const DECLARATIONS = "agent-work/config-declarations.jsonl";
// Next to this hook: /opt/aidw-hooks/ in the image, the mirrored copy in a checkout (node tests).
const HELPER = pyHelper("config_names.py", import.meta.url);
const CALL_TIMEOUT_MS = 10_000;
const GIT_TIMEOUT_MS = 6_000;
const MAX_BUFFER = 64 * 1024 * 1024;

const input = renudgeInput(HOOK_NAME, stage);
const cwd = repoRoot(input);
const failOpen = failOpener(HOOK_NAME, stage, cwd);

// The list as the platform last wrote it. Missing means no list was ever written into this sandbox:
// nudging for every read would be noise, so the harvest alone handles it.
let rows;
try {
  rows = JSON.parse(readFileSync(`${cwd}/${SNAPSHOT}`, "utf8"));
} catch (err) {
  failOpen(err?.code === "ENOENT" ? "no config names snapshot (agent-work/config-names.json)" : "config names snapshot unreadable");
}
if (!Array.isArray(rows)) failOpen("config names snapshot is not a list");
const known = new Set(rows.map((r) => r?.name).filter((n) => typeof n === "string"));
try {
  for (const line of readFileSync(`${cwd}/${DECLARATIONS}`, "utf8").split("\n")) {
    try {
      const name = JSON.parse(line)?.name;
      if (typeof name === "string") known.add(name);
    } catch {
      // a blank or hand-mangled line declares nothing
    }
  }
} catch {
  // nothing declared this turn yet
}

/** `git <args>` from the repo root, its NUL-separated paths; null when git failed. */
function git(args) {
  const proc = spawnSync("git", args, { cwd, encoding: "utf8", timeout: GIT_TIMEOUT_MS, maxBuffer: MAX_BUFFER });
  return proc.status === 0 ? proc.stdout.split("\0").filter(Boolean) : null;
}

const baseline = process.env.AIDW_BASELINE_COMMIT || "";
let changed = git(["diff", "--name-only", "-z", baseline || "HEAD", "--"]);
// No commit yet (an unborn HEAD) and no baseline: every file is untracked, listed below.
if (changed === null && !baseline && git(["rev-parse", "--git-dir"]) !== null) changed = [];
if (changed === null) failOpen(`git diff against ${baseline || "HEAD"} failed or timed out (not a repo?)`);
const untracked = git(["ls-files", "-z", "--others", "--exclude-standard"]);
if (untracked === null) failOpen("git ls-files failed or timed out (not a repo?)");
const paths = [...new Set([...changed, ...untracked])];

let reads = [];
if (paths.length > 0) {
  try {
    const proc = spawnSync("python3", [HELPER, "--reads", ...paths], {
      cwd, encoding: "utf8", timeout: CALL_TIMEOUT_MS, maxBuffer: MAX_BUFFER,
    });
    reads = proc.status === 0 && proc.stdout ? JSON.parse(proc.stdout) : null;
  } catch {
    reads = null;
  }
  if (!Array.isArray(reads)) failOpen("config_names.py --reads subprocess failed, timed out, or produced no usable output");
}

const undeclared = reads.filter((name) => !known.has(name));
if (decide(HOOK_NAME, input, undeclared.map((name) => `undeclared:${name}`)) === "allow") process.exit(0);

process.stderr.write(
  "Your code reads config settings that are not in the repository's config list and that you have not " +
    "declared. Declare each one now, in this same turn:\n" +
    '  aidw-config declare NAME --purpose "what it controls" [--secret] [--value V] [--required-at-startup]\n' +
    "--secret for a credential (it never gets a value from you); --value to propose an ordinary value; " +
    "--required-at-startup only when the app cannot start without it. Tag each test that depends on a " +
    "setting's value with [config:NAME] in its title.\n" +
    undeclared.map((name) => `- ${name}`).join("\n") +
    `\n${FINAL_JSON_LINE}\n`,
);
process.exit(2);
