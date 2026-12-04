// Shared helper: the repo root every Stop hook reads from. The CLI hands a Stop hook `input.cwd`,
// the session's CURRENT directory -- after the model's Bash tool ran `cd apps/web`, that is
// /workspace/repo/apps/web, where `${cwd}/.ai-dev-workflow/...` does not exist and a git listing
// sees only that subtree, so the hook silently allows. Live (acceptance run b5, thread cbeaf19f):
// check-otel-signal-stop found no tech-stack record under apps/web and let a React app with no
// OpenTelemetry signal through -- a minimal-code-to-green INFRA RETRY the hook exists to prevent.
//
// The lookup starts from CLAUDE_PROJECT_DIR when the CLI sets it (Claude Code: the directory it was
// started in, /workspace/repo -- run-as-agent always starts it there), so a nested repo (an
// apps/api/.git), a `cd /tmp` or a `cd ..` never moves it. Without it (Copilot CLI) it starts from
// the session's cwd.
import { spawnSync } from "node:child_process";

// `rev-parse --show-toplevel` is a local walk up to `.git` (milliseconds). The cap only bounds a hung
// git, on top of each hook's own per-call caps; on it the hook reads from the start directory. A
// hook constant, not a setting.
const GIT_TIMEOUT_MS = 2_000;

// One lookup per start directory per hook process: lib/renudge.mjs's fail-open and
// lib/report-fail-open.mjs's default reuse the hook's own answer instead of paying the cap again.
const roots = new Map();

/** The git top-level of CLAUDE_PROJECT_DIR, else of the session's cwd (`input.cwd`), found by git
 * run as this hook's own user. Falls back to that start directory when it is not inside a repo or
 * git fails, and to "." (the process's own cwd, as before stdin is parsed) when there is neither.
 * Never throws. */
export function repoRoot(input) {
  const start = process.env.CLAUDE_PROJECT_DIR || input?.cwd;
  if (typeof start !== "string" || !start) return ".";
  if (!roots.has(start)) {
    const proc = spawnSync("git", ["-C", start, "rev-parse", "--show-toplevel"], {
      encoding: "utf8",
      timeout: GIT_TIMEOUT_MS,
      stdio: ["ignore", "pipe", "ignore"],
    });
    roots.set(start, (proc.status === 0 && proc.stdout.replace(/\r?\n$/, "")) || start);
  }
  return roots.get(start);
}
