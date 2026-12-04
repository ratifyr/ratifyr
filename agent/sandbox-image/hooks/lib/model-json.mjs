// Shared helper: reading a JSON file the MODEL writes during its own turn -- plan's steps.json and
// manifest.json, the specification draft, coverage-commands.json. The platform writes and seeds
// these with json.dumps, so one that won't parse is the model's own edit, and verify rejects it
// (diagram_gate: "<path> is not valid JSON: ..."). Hooks used to read it as empty and report the
// symptom that caused instead -- live 2026-10-19 (thread cbeaf19f): an unescaped quote inside a
// steps.json string read as zero plan steps, check-plan-citations-stop blocked with "every
// criterion is uncited", and the model answered that complaint in prose instead of its final JSON.
// So the parse error is named, with the parser's own line and column, and the turn blocks on it.
// A platform-owned input (the ledger, an approved artifact) keeps its hook's own fail-open.
//
// The message is python's json (the gate's own parser, so the text is the one verify would give):
// JSON.parse names no position for an unexpected token (a trailing comma) or a cut-off file. Where
// python3 can't answer, JSON.parse's own message stands. Where python accepts what JSON.parse
// rejects (NaN, Infinity), the gate will not reject it either, so the hook fails open instead.
// python runs isolated (-I): a json.py the model planted in the session's cwd is never imported.
import { existsSync, readFileSync } from "node:fs";
import { spawnSync } from "node:child_process";
import { FINAL_JSON_LINE } from "./renudge.mjs";
import { reportFailOpen } from "./report-fail-open.mjs";

// Only paid on a file that already failed JSON.parse.
const PYTHON_PARSE_TIMEOUT_MS = 5000;
const PYTHON_PARSE = "import json, sys\ntry:\n    json.loads(sys.stdin.buffer.read().decode('utf-8', 'replace'))\nexcept ValueError as e:\n    print(e)";

/** `{doc}`: `relPath` under `cwd` parsed, or doc undefined when the file is absent, can't be read
 * (a logged fail-open -- an I/O error is not the model's to fix) or parses only in python (a logged
 * fail-open). `{error}` when it won't parse:
 * "<relPath> is not valid JSON: <the parser's message, with its line and column>". */
export function readModelJson(hook, stage, cwd, relPath) {
  const path = `${cwd}/${relPath}`;
  if (!existsSync(path)) return {};
  let text;
  try {
    text = readFileSync(path, "utf8");
  } catch (err) {
    reportFailOpen(hook, stage, `unreadable file: ${relPath} (${err?.code || "error"})`, cwd);
    return {};
  }
  try {
    return { doc: JSON.parse(text) };
  } catch (err) {
    const py = spawnSync("python3", ["-I", "-c", PYTHON_PARSE], { input: text, encoding: "utf8", timeout: PYTHON_PARSE_TIMEOUT_MS });
    const pyMessage = py.status === 0 ? py.stdout.trim() : "";
    if (py.status === 0 && !pyMessage) {
      reportFailOpen(hook, stage, `${relPath} parses in python's json but not in JSON.parse (NaN or Infinity?)`, cwd);
      return {};
    }
    // JSON.parse's can quote the file's own text, newlines and all: kept to one line.
    return { error: `${relPath} is not valid JSON: ${pyMessage || err.message.replace(/\s+/g, " ")}` };
  }
}

/** Blocks the turn (exit 2) naming every set entry of `errors` (readModelJson's `error`s); returns
 * when none is set. */
export function blockOnUnparseable(errors) {
  const named = errors.filter(Boolean);
  if (named.length === 0) return;
  process.stderr.write(
    "A file you wrote this turn does not parse, so nothing in it can be checked and verify will " +
      "reject it -- fix it now, in this same turn, before finishing:\n" +
      named.map((e) => `- ${e}`).join("\n") +
      `\n${FINAL_JSON_LINE}\n`,
  );
  process.exit(2);
}
