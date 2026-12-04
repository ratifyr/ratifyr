// Test support for the opt-in Stop hooks' re-nudge (lib/renudge.mjs, ruling R3). Every Stop stdin
// is built from the step-0 captures beside this file (claude-stop-stdin-{first,active}.json, the
// real Claude CLI's Stop payload, sanitized -- recapture them when the unpinned CLI changes), with a
// random session_id and a private temp dir (TMPDIR, TMP and TEMP) per hook harness.
import { spawnSync } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { randomUUID } from "node:crypto";
import { tmpdir } from "node:os";
import { basename, dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { STATE_DIR_NAME } from "../lib/renudge.mjs";

const HERE = dirname(fileURLToPath(import.meta.url));
export const FAIL_OPEN_LOG = ".ai-dev-workflow/hook-fail-opens.jsonl";

/** The captured Stop payload ("first" or "active") with `overrides` applied. */
export function stopInput(kind, overrides = {}) {
  return { ...JSON.parse(readFileSync(join(HERE, `claude-stop-stdin-${kind}.json`), "utf8")), ...overrides };
}

/** How many fail-open lines a hook has logged under `root`. */
export function failOpens(root) {
  const log = join(root, FAIL_OPEN_LOG);
  return existsSync(log) ? readFileSync(log, "utf8").trim().split("\n").filter(Boolean).length : 0;
}

// The hooks shell out to bash, git and python3 -- present in the sandbox image, not on a Windows box.
const runs = (cmd, args) => spawnSync(cmd, args).status === 0;
export const SKIP_UNLESS_HOOK_DEPS =
  !(existsSync("/bin/bash") && runs("git", ["--version"]) && runs("python3", ["-c", "pass"])) && "needs bash, git and python3";

/** A throwaway git repo holding `files` ({relPath: content}). */
export function makeRepo(files = {}) {
  const root = mkdtempSync(join(tmpdir(), "aidw-renudge-repo-"));
  writeFiles(root, files);
  spawnSync("git", ["init", "-q"], { cwd: root });
  return root;
}

export function writeFiles(root, files) {
  for (const [rel, content] of Object.entries(files)) {
    mkdirSync(dirname(join(root, rel)), { recursive: true });
    writeFileSync(join(root, rel), content);
  }
}

/** Runs the real hook at `hookPath` against `root`, one session, its own temp dir. */
export function harness(hookPath, root, env) {
  const tmp = mkdtempSync(join(tmpdir(), "aidw-renudge-tmp-"));
  const sid = randomUUID();
  const statePath = join(tmp, STATE_DIR_NAME, sid, `${basename(hookPath, ".mjs")}.json`);
  return {
    root,
    stop: (kind) =>
      spawnSync(process.execPath, [hookPath], {
        cwd: root,
        env: { ...process.env, ...env, TMPDIR: tmp, TMP: tmp, TEMP: tmp },
        input: JSON.stringify(stopInput(kind, { session_id: sid, cwd: root })),
        encoding: "utf8",
        timeout: 60000,
      }),
    state: () => (existsSync(statePath) ? JSON.parse(readFileSync(statePath, "utf8")) : null),
    seed: (state) => writeFiles(dirname(statePath), { [basename(statePath)]: JSON.stringify(state) }),
    cleanup: () => {
      rmSync(tmp, { recursive: true, force: true, maxRetries: 3 });
      rmSync(root, { recursive: true, force: true, maxRetries: 3 });
    },
  };
}
