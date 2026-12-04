#!/usr/bin/env node
// Stop hook: runs adversarial-compliance's own deterministic verdict logic
// (gates/adversarial_gate.evaluate_audit) against THIS turn's own report, for a same-turn signal,
// instead of waiting a full draft->verify round-trip for gates/adversarial_gate.verify_
// adversarial_compliance to report the identical thing.
//
// WHY A PYTHON SUBPROCESS, NOT A JS PORT: evaluate_audit's verdict logic (blocking verdicts,
// per-finding critical/major severity) lives in gates/adversarial_audit_checks.py (extracted
// 2026-09-29, Task 10, from adversarial_gate.py, which imports it back unchanged -- see that
// module's own docstring), COPY'd in below UNMODIFIED and stdlib-only, so this hook shells out to
// the REAL implementation instead of a second, independently-drifting copy.
//
// NO ON-DISK REPORT ARTIFACT: unlike e.g. plan's steps.json, this stage's report never touches a
// repo file before the gate runs -- it is the model's own final turn message (graph.py's
// make_draft_node calls structured_output.ainvoke_structured, whose whole contract is "respond
// with a single JSON object matching the schema as your FINAL message"). So this hook reads the
// SAME transcript check-full-read-stop.mjs/require-skills-stop.mjs already rely on
// (`input.transcript_path`, already on disk by the time Stop fires) via the shared
// lib/read-final-json.mjs helper, instead of a file this stage never writes.
//
// readiness !== true (the model is still asking a clarifying question, per
// AdversarialAuditDraftResponse's own `clarifying_questions`) is treated as routine, not a
// failure: `report` is legitimately absent/incomplete on that attempt, and flagging it here would
// be a false rejection of a normal not-ready-yet turn.
//
// STAGE-SCOPED VIA AIDW_STAGE == "adversarial-compliance" (mirrors check-coverage-stop.mjs's own
// stage gate): this hook's transcript-scan is meaningless for any other stage's own final-message
// shape.
//
// PROVIDER COVERAGE, DISCLOSED: the assistant-message content-blocks array this reads is the SAME
// structure check-full-read-stop.mjs already relies on for Claude (confirmed live there), just
// filtered for `type: "text"` instead of `type: "tool_use"` -- not a new, unconfirmed shape. No
// live Copilot transcript sample has confirmed its own final-message shape the way that hook's own
// header discloses for Read tool_use blocks; unlike that hook, this one is registered for both
// providers anyway, because a shape mismatch fails safe by construction here -- extractFinalJson
// simply finds no matching assistant text and this hook no-ops (exit 0), never a false rejection.
import { repoRoot } from "./lib/repo-root.mjs";
import { FINAL_JSON_LINE } from "./lib/renudge.mjs";
import { readReadyFinalJson, runPyCheck, stopInput } from "./lib/stop-hook.mjs";

const HOOK_NAME = "check-adversarial-stop";
const stage = process.env.AIDW_STAGE || "unknown";

if (stage !== "adversarial-compliance") process.exit(0);

// One nudge per turn, never a loop -- same convention as every other Stop hook in this image.
const input = stopInput(HOOK_NAME, stage);
const cwd = repoRoot(input);

const parsed = readReadyFinalJson(HOOK_NAME, stage, input, cwd);
const result =
  runPyCheck(HOOK_NAME, stage, cwd, "/opt/aidw-hooks/adversarial_audit_checks.py", { report: parsed.report ?? null }) ??
  process.exit(0); // infra gap -- never a false rejection

if (result.passed) process.exit(0);

process.stderr.write(
  "The adversarial audit's own report does NOT conform to the approved Plan and Specification -- " +
    "the deterministic gate will reject this at verify time. THIS SESSION IS READ-ONLY: you cannot " +
    "edit code right now, so the only action available in this same turn is to correct the audit's " +
    "OWN report (severity/verdict) if a finding below is genuinely wrong about the Plan -- say so " +
    "with evidence, do not just lower its severity to make this pass. If it's genuinely a " +
    "compliance gap, leave it reported as-is; a separate, write-capable fix pass handles the actual " +
    "code fix after this stage, not this turn:\n" +
    (result.reasons || []).map((r) => `- ${r}`).join("\n") +
    `\n${FINAL_JSON_LINE}\n`,
);
process.exit(2);
