#!/usr/bin/env node
// Stop hook: runs remediation's own deterministic verdict logic
// (gates/remediation_gate.evaluate_remediation) against THIS turn's own report, for a same-turn
// signal, instead of waiting a full draft->verify round-trip for
// gates/remediation_gate.verify_remediation to report the identical thing.
//
// WHY A PYTHON SUBPROCESS, NOT A JS PORT: evaluate_remediation's verdict logic (unexplained
// actionable findings, fabricated finding ids, scanner-suppression detection) lives in
// gates/remediation_evaluate_checks.py (extracted 2026-09-29, Task 10, from remediation_gate.py,
// which imports it back unchanged -- see that module's own docstring), COPY'd in below UNMODIFIED
// and stdlib-only, so this hook shells out to the REAL implementation instead of a second,
// independently-drifting copy.
//
// THREE INPUTS, THREE SOURCES, NO RE-SCAN:
//   - `scan`: repo-scan-latest.json, already on disk -- remediation_scan_node (the stage's own
//     pre-draft node) publishes it BEFORE the draft turn starts, so it is real by the time this
//     hook runs. This hook does not re-run the scan itself; verify_remediation's own deterministic
//     gate still does that at verify time with the full budget.
//     NO RE-SCAN MEANS THIS `scan` IS STALE BY DESIGN, NOT JUST BY ACCIDENT: it's a snapshot from
//     BEFORE this same turn's own fixes landed, so "still open in `scan`" cannot distinguish a
//     genuinely-unaddressed finding from one this very turn just fixed. remediation_gate.py's own
//     comment explains why it explicitly REFUSES this exact file and always re-scans fresh instead
//     -- this hook structurally cannot do that (no exec-in-sandbox capability here, and a full
//     re-scan inside a Stop hook would defeat the point of a fast, same-turn nudge). So this hook
//     passes `scan_is_fresh: false` to evaluate_remediation below, which skips ONLY the "still open
//     after remediation" check (item 1) that depends on scan freshness -- the fabrication (item 2)
//     and scanner-suppression (item 3) checks don't need a fresh scan and still run normally.
//   - `content` (the report itself: findings_addressed/known_gaps/...): like
//     adversarial-compliance, this stage has no on-disk report artifact before the gate runs --
//     content_field=None means the whole structured response IS the report (graph.py's
//     make_draft_node / structured_output.ainvoke_structured: "respond with a single JSON object
//     matching the schema as your FINAL message"). Read via the shared lib/read-final-json.mjs
//     transcript parser, same mechanism check-adversarial-stop.mjs uses and for the same reason.
//   - `changed_files`/`added_lines`: gates/remediation_gate.py's own `_stage_diff` computes these
//     via `git diff` against this stage's own baseline_commit -- this hook does the identical git
//     calls against AIDW_BASELINE_COMMIT. `prior_ids` is only the baseline's copy of the scan
//     (`git show`): `_prior_finding_ids` also unions the ids the platform recorded in graph state
//     when it published a scan, which this hook cannot read -- here `scan` is that published file
//     itself, so its ids already count as known. AIDW_BASELINE_COMMIT
//     (StageSpec.capture_baseline_commit=True for remediation; claude_chat_model.py's/
//     copilot_chat_model.py's `_baseline_commit_env_prefix` exposes it to this same sandboxed
//     turn, so it is already in this hook's own process.env).
//
// readiness !== true is treated as routine, not a failure -- same reasoning as
// check-adversarial-stop.mjs: RemediationDraftResponse also carries `clarifying_questions`, and a
// not-ready-yet attempt legitimately has an incomplete report.
//
// STAGE-SCOPED VIA AIDW_STAGE == "remediation" (mirrors check-coverage-stop.mjs's own stage gate).
//
// PROVIDER COVERAGE, DISCLOSED: same posture as check-adversarial-stop.mjs's own header -- the
// assistant-message content-blocks array `content` reads from is the SAME structure check-full-
// read-stop.mjs already relies on for Claude (confirmed live there), just filtered for
// `type: "text"` instead of `type: "tool_use"`. No live Copilot transcript sample confirms its own
// final-message shape; registered for both providers anyway because a shape mismatch fails safe
// by construction (no matching text found -> no-op, never a false rejection).
import { execSync } from "node:child_process";
import { reportFailOpen } from "./lib/report-fail-open.mjs";
import { repoRoot } from "./lib/repo-root.mjs";
import { FINAL_JSON_LINE } from "./lib/renudge.mjs";
import { readReadyFinalJson, readRepoJson, runPyCheck, stopInput } from "./lib/stop-hook.mjs";

const HOOK_NAME = "check-remediation-stop";
const stage = process.env.AIDW_STAGE || "unknown";

if (stage !== "remediation") process.exit(0);

const SCAN_PATH = ".ai-dev-workflow/repo-scan-latest.json";

// One nudge per turn, never a loop -- same convention as every other Stop hook in this image.
const input = stopInput(HOOK_NAME, stage);
const cwd = repoRoot(input);
const parsed = readReadyFinalJson(HOOK_NAME, stage, input, cwd);

// Absent: the pre-draft scan is not written yet -- routine, not a failure. Present but unreadable or
// invalid JSON is a genuine problem, recorded as a fail-open.
const scan = readRepoJson(HOOK_NAME, stage, cwd, SCAN_PATH);
if (scan === undefined) process.exit(0);

// changed_files/added_lines: mirrors remediation_gate.py's own _stage_diff exactly; prior_ids is
// only the baseline half of _prior_finding_ids (see the header) -- same baseline_commit -- absent
// AIDW_BASELINE_COMMIT (never captured, or a stage run before capture_baseline_commit applied)
// degrades to "no diff, no prior scan", the identical fallback both host-side functions already
// return for baseline_commit=None. Shape-validated (a real value is always `git rev-parse HEAD`'s
// own hex SHA) before it reaches an interpolated shell string below -- an env var, however this
// pipeline sets it today, must never be trusted into a shell command unchecked.
// Node's execSync default maxBuffer is 1 MiB, and the diff carries 30 context lines per hunk: one
// lockfile rewrite crosses that. 64 MiB is far past any realistic remediation diff without being
// large enough to mask a runaway command (check-ac-residue-stop.mjs sizes its own listing the same way).
const DIFF_MAX_BUFFER_BYTES = 64 * 1024 * 1024;
const rawBaselineCommit = process.env.AIDW_BASELINE_COMMIT;
const baselineCommit = rawBaselineCommit && /^[0-9a-f]{7,40}$/i.test(rawBaselineCommit) ? rawBaselineCommit : null;

let changedFiles = [];
let addedLines = "";
let priorIds = null;
if (baselineCommit) {
  try {
    changedFiles = execSync(`git diff --name-only ${baselineCommit} -- .`, {
      cwd, encoding: "utf8", shell: "/bin/bash",
    }).split("\n").map((l) => l.trim()).filter(Boolean);
  } catch {
    changedFiles = [];
  }
  try {
    // Added lines plus their context window, hunk breaks and per-file `diff --git` / "new file mode"
    // markers: exactly what suppression_checks.DIFF_CONTEXT_LINES / DIFF_LINES_FILTER say (its
    // self-check asserts this line).
    addedLines = execSync(`git diff -U30 ${baselineCommit} -- . | grep -E '^(diff --git|new file mode|[+ @])' || true`, {
      cwd, encoding: "utf8", shell: "/bin/bash", maxBuffer: DIFF_MAX_BUFFER_BYTES,
    });
  } catch {
    // Never "no diff": an empty diff would read as "no suppressions" and pass every suppression check.
    reportFailOpen(HOOK_NAME, stage, "could not read the stage's diff (git failed or it overflowed maxBuffer)", cwd);
    process.exit(0); // infra gap -- never a false rejection; remediation's host-side verify still checks
  }
  try {
    const raw = execSync(
      `git show ${baselineCommit}:${SCAN_PATH} 2>/dev/null || true`,
      { cwd, encoding: "utf8", shell: "/bin/bash" },
    ).trim();
    if (raw) {
      const prior = JSON.parse(raw);
      priorIds = [...new Set((prior.findings || []).map((f) => String(f.id)))];
    }
  } catch {
    priorIds = null; // unreadable/malformed prior scan -- the fabrication check is skipped, not guessed
  }
}

const payload = {
  content: parsed,
  scan,
  changed_files: changedFiles,
  added_lines: addedLines,
  prior_ids: priorIds,
  scan_is_fresh: false,
};
const result =
  runPyCheck(HOOK_NAME, stage, cwd, "/opt/aidw-hooks/remediation_evaluate_checks.py", payload) ??
  process.exit(0); // infra gap -- never a false rejection

if (result.passed) process.exit(0);

process.stderr.write(
  "Remediation is not complete -- the deterministic gate will reject this at verify time. Each " +
    "item below is either a finding that is STILL gating/actionable and unexplained, a claimed fix " +
    "that does not correspond to a real finding, or an attempt to silence a scanner. Fix the code, " +
    "or put the finding in `known_gaps` with its real reason, now, in this same turn, before " +
    "finishing:\n" +
    (result.reasons || []).map((r) => `- ${r}`).join("\n") +
    `\n${FINAL_JSON_LINE}\n`,
);
process.exit(2);
