// Shared helper for the OPT-IN Stop hooks (ruling R3): one extra nudge when a fix introduces a NEW
// finding, or leaves a gate-backed one in place (decide's `gateBacked`). Every other Stop hook in this image still exits at once on `stop_hook_active` (one nudge
// per turn); the five that import this re-run their check on an active Stop instead and block once
// more only if it finds something the earlier Stops of this turn did not.
//
// Contract observed live against the Claude CLI (step 0, 2026-10-19; fixtures/claude-stop-stdin-*):
// every Stop's stdin carries `session_id`, unchanged across `--resume`; `stop_hook_active` is false
// at the first Stop of each `claude -p` process (a resumed one too) and true at every Stop after a
// block; and the CLI keeps going after a block at an active Stop, so the cap here is what bounds it.
//
// A finding is a canonical `<kind>:<subject>` string -- an AC id, or a file path plus the offending
// call text; never a line number, a count or message text -- so a re-worded or re-counted message
// is not "new". State lives in `<os.tmpdir()>/aidw-hook-state/<session_id>/<hook>.json`, which the
// agent can write to: hooks are nudges, the gates stay authoritative.
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { reportFailOpen } from "./report-fail-open.mjs";
import { repoRoot } from "./repo-root.mjs";

// Not settings (R3): the protocol's own shape.
export const RENUDGE_CAP = 1;
export const STATE_DIR_NAME = "aidw-hook-state";
export const FINAL_JSON_LINE = "After fixing, end your turn the way your task requires (with its final JSON reply, if it has one).";
const SESSION_ID_RE = /^[A-Za-z0-9-]+$/;

function statePath(hook, input) {
  const sid = input?.session_id;
  return typeof sid === "string" && SESSION_ID_RE.test(sid) ? join(tmpdir(), STATE_DIR_NAME, sid, `${hook}.json`) : null;
}

function writeState(path, state) {
  mkdirSync(dirname(path), { recursive: true });
  writeFileSync(path, JSON.stringify(state));
}

/** Call right after stdin is parsed, before any other exit. A first Stop resets this hook's state
 * for the turn. Returns false when the hook should exit 0 now: an active Stop with no usable
 * session id keeps today's one-nudge rule. */
export function begin(hook, input) {
  const path = statePath(hook, input);
  if (!input?.stop_hook_active) {
    if (path) {
      try {
        writeState(path, { seen: [], renudges: 0 });
      } catch {
        // decide()'s active Stop reads it back and reports the gap
      }
    }
    return true;
  }
  return path !== null;
}

/** "block" or "allow" for this Stop's `findings` (an array of `<kind>:<subject>` strings). `gateBacked`
 * names findings a deterministic gate rejects: one of those still present at an active Stop uses the same
 * single re-nudge as a new finding (seen or not), since letting the turn end on it costs a whole redraft lap.
 * Observed live: an ac-to-tests turn fixed five of six nudged findings, kept a near-duplicate pair, and the
 * gate sent the stage back for it. */
export function decide(hook, input, findings, { gateBacked = [] } = {}) {
  const path = statePath(hook, input);
  const found = [...new Set(findings)];
  if (!input?.stop_hook_active) return firstStop(path, found);
  if (!path) return "allow"; // today's rule, nothing to log

  const failOpen = (reason) => {
    reportFailOpen(hook, process.env.AIDW_STAGE || "unknown", reason, repoRoot(input));
    return "allow";
  };
  const { state, reason } = loadState(path);
  if (reason) return failOpen(reason);

  const seen = new Set(state.seen);
  const persisting = new Set(gateBacked);
  const block = found.some((f) => !seen.has(f) || persisting.has(f)) && state.renudges < RENUDGE_CAP;
  try {
    // A block that can't be recorded would repeat forever, so it allows instead.
    writeState(path, { seen: [...new Set([...state.seen, ...found])].sort(), renudges: state.renudges + (block ? 1 : 0) });
  } catch (err) {
    return failOpen(`re-nudge state unwritable (${err?.code || "error"})`);
  }
  return block ? "block" : "allow";
}

/** A first Stop: records its findings (best effort) and blocks on any. */
function firstStop(path, found) {
  if (path) {
    try {
      writeState(path, { seen: found.sort(), renudges: 0 });
    } catch {
      // the active Stop reports it
    }
  }
  return found.length > 0 ? "block" : "allow";
}

/** `{state}` read back from `path`, or `{reason}` it cannot be used. */
function loadState(path) {
  let state;
  try {
    state = JSON.parse(readFileSync(path, "utf8"));
  } catch (err) {
    return { reason: err?.code === "ENOENT" ? "no re-nudge state for an active Stop" : `re-nudge state unreadable (${err?.code || "parse"})` };
  }
  if (!Array.isArray(state?.seen) || !Number.isInteger(state?.renudges)) return { reason: "re-nudge state malformed" };
  return { state };
}
