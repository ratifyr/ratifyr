// PreToolUse(Bash) hook: hands the agent's command to RTK (`rtk hook claude`, github.com/rtk-ai/rtk),
// which rewrites e.g. `npm test` -> `rtk npm test` so build/test/git/lint output is compressed
// (failures and errors kept, noise dropped) before it reaches the model. Registered in
// /etc/claude-code/managed-settings.json (Dockerfile).
//
// Only acts when the server turned RTK on for this turn: AIDW_RTK=1, set per turn by
// claude_chat_model._rtk_env_prefix from config.RTK_STAGES. Never rewrites a command that pipes or
// redirects to a file: that output is being CAPTURED -- a tee'd log a gate parses (ac_test_run.md
// -> ac_coverage_gate needs every passing test name), a `> report.json` -- and RTK keeps failures
// only. RTK's own refusal list does not cover this: it re-attaches redirects and rewrites a pipe's
// first command. fd duplication (`2>&1`) is not a capture and is fine.
//
// Fails open: on any error it prints nothing and exits 0 -- the command runs unchanged. This hook
// must never block or break a Bash call.
import { spawnSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { pathToFileURL } from "node:url";

export function shouldRewrite(command, env) {
  if (env.AIDW_RTK !== "1" || typeof command !== "string" || !command.trim()) return false;
  // Drop fd duplications (2>&1) before looking for a pipe or redirect. The digits in front of `>&`
  // are left behind, which is harmless: the test below only looks for | < >.
  return !/[|<>]/.test(command.replace(/>&\d+/g, ""));
}

function main() {
  let input;
  let command;
  try {
    input = readFileSync(0, "utf8");
    command = JSON.parse(input)?.tool_input?.command;
  } catch {
    return;
  }
  if (!shouldRewrite(command, process.env)) return;
  const rtk = spawnSync("rtk", ["hook", "claude"], { input, encoding: "utf8", timeout: 8000 });
  if (rtk.status === 0 && rtk.stdout) process.stdout.write(rtk.stdout);
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) main();
