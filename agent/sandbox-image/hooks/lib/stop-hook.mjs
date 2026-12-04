// Shared helper: the plumbing every Stop hook in this image repeats around its own check -- reading
// the Stop input, the one-nudge or re-nudge gate, the transcript's final JSON reply, a platform-owned
// JSON file, the files a check reads, and the `/opt/aidw-hooks/<name>.py` helper call. Each keeps the
// fail-open contract the hooks always had: an infrastructure gap records itself (lib/report-fail-open.mjs)
// and exits 0, never blocking a turn; a routine "nothing to check yet" exits 0 silently. Blocking
// stays in each hook: the hook writes its own message, ends it with FINAL_JSON_LINE and exits 2.
import { existsSync, readFileSync } from "node:fs";
import { basename } from "node:path";
import { spawnSync } from "node:child_process";
import { blockOnUnparseable, readModelJson } from "./model-json.mjs";
import { extractFinalJson } from "./read-final-json.mjs";
import { begin } from "./renudge.mjs";
import { reportFailOpen } from "./report-fail-open.mjs";

// The helper's own budget when a hook names none: inside the Stop entry's 30 s default.
const DEFAULT_HELPER_TIMEOUT_MS = 20_000;

// What a helper call that could not answer records, by the wording each hook has always logged:
// [the call failed or printed nothing, its output did not parse].
const HELPER_FAILURE_REASONS = {
  short: (name) => [`${name} subprocess failed, timed out, or produced no output`, `unparsable ${name} output`],
  long: (name) => [
    `${name} subprocess failed, timed out, or produced no output`,
    `${name} subprocess failed, timed out, or returned unparsable output`,
  ],
  usable: (name) => Array(2).fill(`${name} subprocess failed, timed out, or produced no usable output`),
};

/** The Stop input parsed from stdin. Stdin that is unreadable or not JSON records the fail-open
 * (before any input names a repo, so at the repo root above the process's own directory) and
 * exits 0. */
export function readStopInput(hook, stage) {
  try {
    return JSON.parse(readFileSync(0, "utf8"));
  } catch {
    reportFailOpen(hook, stage, "unreadable or invalid stdin JSON");
    process.exit(0); // no readable stdin -- fail open
  }
}

/** The Stop input of a one-nudge hook: exits 0 on an active Stop (`stop_hook_active`), so a hook
 * blocks once per turn and never loops. */
export function stopInput(hook, stage) {
  const input = readStopInput(hook, stage);
  if (input.stop_hook_active) process.exit(0);
  return input;
}

/** The Stop input of an opt-in re-nudge hook: exits 0 when lib/renudge.mjs's `begin` says this Stop
 * has nothing to re-check. */
export function renudgeInput(hook, stage) {
  const input = readStopInput(hook, stage);
  if (!begin(hook, input)) process.exit(0);
  return input;
}

/** A `(reason) => never` that records `reason` as this hook's fail-open under `root` and exits 0. */
export function failOpener(hook, stage, root) {
  return (reason) => {
    reportFailOpen(hook, stage, reason, root);
    process.exit(0);
  };
}

/** The transcript at the input's `transcript_path`; one that can't be read (or no path at all)
 * records the fail-open under `root` and exits 0. */
export function readTranscript(hook, stage, input, root) {
  try {
    return readFileSync(input.transcript_path, "utf8");
  } catch {
    reportFailOpen(hook, stage, "unreadable transcript file", root);
    process.exit(0); // unreadable transcript -- fail open, same contract as every transcript-reading hook
  }
}

/** The model's final JSON reply once it says it is done (`readiness === true`). Exits 0 when there is
 * no transcript yet, no parseable final JSON, or the model is not done this attempt -- routine, not
 * a failure. */
export function readReadyFinalJson(hook, stage, input, root) {
  if (!input.transcript_path) process.exit(0); // nothing to read yet
  const parsed = extractFinalJson(readTranscript(hook, stage, input, root));
  if (!parsed || parsed.readiness !== true) process.exit(0);
  return parsed;
}

/** A platform-owned JSON file, `relPath` under `root`: undefined when it is absent (not this stage's
 * turn, or not written yet) and when it is present but unreadable or invalid, which also records a
 * fail-open. */
export function readRepoJson(hook, stage, root, relPath) {
  const path = `${root}/${relPath}`;
  if (!existsSync(path)) return undefined;
  try {
    return JSON.parse(readFileSync(path, "utf8"));
  } catch {
    reportFailOpen(hook, stage, `unreadable or invalid JSON: ${relPath}`, root);
    return undefined;
  }
}

/** `{path: text}` for each of `paths` (repo-relative, under `root`) that reads; one that doesn't is
 * left out -- a race with the model's own in-flight write is not the hook's problem to report. */
export function readRepoFiles(root, paths) {
  const texts = {};
  for (const path of paths) {
    try {
      texts[path] = readFileSync(`${root}/${path}`, "utf8");
    } catch {
      // left out, see above
    }
  }
  return texts;
}

/** One model-written JSON file, `relPath` under `root` (lib/model-json.mjs), parsed: blocks the turn,
 * naming the parse error, when it won't parse; undefined when it is absent or unreadable. */
export function readModelDoc(hook, stage, root, relPath) {
  const { doc, error } = readModelJson(hook, stage, root, relPath);
  blockOnUnparseable([error]);
  return doc;
}

/** The plan draft's two model-written files (lib/model-json.mjs): blocks the turn on one that won't
 * parse, exits 0 when neither exists (not this stage's turn), else `{stepsDoc, manifestDoc}`, either
 * undefined when absent. */
export function readPlanDraft(hook, stage, root, stepsPath, manifestPath) {
  const steps = readModelJson(hook, stage, root, stepsPath);
  const manifest = readModelJson(hook, stage, root, manifestPath);
  blockOnUnparseable([steps.error, manifest.error]);
  if (steps.doc === undefined && manifest.doc === undefined) process.exit(0); // not this stage's turn
  return { stepsDoc: steps.doc, manifestDoc: manifest.doc };
}

/** Runs the python helper at `script` with `payload` as JSON on stdin and returns its parsed stdout.
 * A helper that fails, times out, prints nothing or prints something unparsable records a fail-open
 * under `root` (worded by `failure`: "short", "long" or "usable", see HELPER_FAILURE_REASONS, with
 * `note` appended) and returns undefined: an infra gap, never a false rejection. `flag` selects the
 * helper's mode; the remaining options (maxBuffer) go to spawnSync. */
export function runPyCheck(hook, stage, root, script, payload, options = {}) {
  const { flag = "--check-hook", timeout = DEFAULT_HELPER_TIMEOUT_MS, failure = "short", note = "", ...spawnOptions } = options;
  const [failed, unparsable] = HELPER_FAILURE_REASONS[failure](basename(script));
  let reason = failed;
  try {
    const proc = spawnSync("python3", [script, flag], { input: JSON.stringify(payload), encoding: "utf8", timeout, ...spawnOptions });
    if (proc.status === 0 && proc.stdout) return JSON.parse(proc.stdout);
  } catch {
    reason = unparsable;
  }
  reportFailOpen(hook, stage, `${reason}${note}`, root);
  return undefined;
}

/** runPyCheck with `{path: text}` of `paths` (readRepoFiles) as the payload; undefined, without
 * calling the helper, when none of them reads -- nothing to check yet, not a failure. */
export function runPyCheckOnFiles(hook, stage, root, script, paths, options = {}) {
  const files = readRepoFiles(root, paths);
  if (Object.keys(files).length === 0) return undefined;
  return runPyCheck(hook, stage, root, script, files, options);
}
