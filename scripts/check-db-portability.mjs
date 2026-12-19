#!/usr/bin/env node
// Database portability guard (step 1, PostgreSQL): the agent's SQL must run on both engines, so a database
// driver is imported only by agent/src/db/pool.py and db/conn.py (plus checkpoint.py and the move tool), and
// engine-specific SQL lives only in agent/src/db/dialect.py. Scans agent/src/**/*.py and agent/*.py (main.py,
// run_headless.py and the other top-level scripts):
//   - a driver import (psycopg, pyodbc) outside those files;
//   - an engine-specific SQL keyword inside a Python string literal outside them. Docstrings and comments are
//     prose, never SQL, so they are not read; SQL keywords match as uppercase whole words, and the jsonb types and
//     functions and string_agg in any case, as PostgreSQL reads them.
//
//   node scripts/check-db-portability.mjs          # exit 1 on any finding
//   node scripts/check-db-portability.mjs --warn   # print the findings, exit 0
//   node scripts/check-db-portability.mjs --hook   # Stop hook: skip unless agent Python changed
import { execFileSync } from "node:child_process";
import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { sourceFiles } from "./lib/source-files.mjs";

const DRIVER_OK = new Set(["agent/src/db/pool.py", "agent/src/db/conn.py", "agent/src/checkpoint.py", "agent/src/move_from_sqlserver.py"]);
const SQL_OK = new Set([...DRIVER_OK, "agent/src/db/dialect.py"]);
const DRIVER_IMPORT = /^\s*(?:import|from)\s+(?:psycopg\w*|pyodbc)\b/;
const PG_TYPES = "text|int|integer|bigint|smallint|uuid|jsonb?|timestamp(?:tz)?|boolean|bool|citext|regclass|date|numeric|varchar|bytea|interval";
export const KEYWORDS = [
  ["ON CONFLICT", /\bON\s+CONFLICT\b/],
  ["RETURNING", /\bRETURNING\b/],
  ["pg_", /\bpg_/],
  ["::", new RegExp(`::(?:${PG_TYPES})\\b`)],
  ["set_config(", /\bset_config\(/],
  ["citext", /\bcitext\b/],
  ["LIMIT", /\bLIMIT\s+(?:\d|%s|\{|ALL\b)/], // its row count follows; prose says "A LIMIT" too
  ["ILIKE", /\bILIKE\b/],
  ["DISTINCT ON", /\bDISTINCT\s+ON\b/],
  ["= ANY(", /=\s*ANY\s*\(/],
  ["jsonb", /\bjsonb/i],
  ["string_agg", /\bstring_agg\b/i],
  ["MERGE", /\bMERGE\b/],
  ["HOLDLOCK", /\bHOLDLOCK\b/],
  ["TOP", /\bTOP\s/],
  ["SYSUTCDATETIME", /\bSYSUTCDATETIME\b/],
  ["sp_", /\bsp_/],
  ["ISNULL(", /\bISNULL\(/],
  ["ISJSON", /\bISJSON\b/],
  ["JSON_VALUE", /\bJSON_VALUE\b/],
  ["TRY_CAST", /\bTRY_CAST\b/],
  ["OUTPUT INSERTED", /\bOUTPUT\s+INSERTED\b/],
  ["NVARCHAR", /\bNVARCHAR\b/],
];
// A string literal's opening: its quote, after an optional prefix (r, b, u, f, rb, fr, ...) that does not
// continue an identifier.
const OPENING = /(?<!\w)[rRbBuUfF]{0,2}('''|"""|'|")/y;
const blank = (piece) => piece.replace(/[^\n]/g, " ");

/** Where the string whose body starts at `from` closes: the offset of its closing quote (a backslash always
 * escapes the next character, as in Python's tokenizer); a one-line string stops at its line end. */
function closingQuote(text, from, quote) {
  for (let j = from; j < text.length; j++) {
    const ch = text.charAt(j);
    if (ch === "\\") j++;
    else if (text.startsWith(quote, j) || (quote.length === 1 && ch === "\n")) return j;
  }
  return text.length;
}

/** A docstring, approximately: the first thing on its line, right after the file start or a line ending in `:`
 * (a def/class header; a bare string after if/else/try is a no-op statement, prose too). */
function isDocstring(text, at, lastCode) {
  const lineStart = text.lastIndexOf("\n", at - 1) + 1;
  return (lastCode === "" || lastCode === ":") && text.slice(lineStart, at).trim() === "";
}

/** The token at offset `i`: a comment (to its line end), a string literal (`quote`, and its body from `start`
 * to `close`), or one character of code (no `quote`, `code: true`). `end`: the offset after it. */
function tokenAt(text, i) {
  if (text.charAt(i) === "#") {
    const lineEnd = text.indexOf("\n", i);
    return { end: lineEnd < 0 ? text.length : lineEnd };
  }
  OPENING.lastIndex = i;
  const m = OPENING.exec(text);
  if (!m) return { end: i + 1, code: true };
  const quote = m[1], start = i + m[0].length, close = closingQuote(text, start, quote);
  return { end: Math.min(close + quote.length, text.length), quote, start, close };
}

/** Python source split into `code` (strings and comments blanked, newlines kept) and its string literals as
 * `{ start, body, doc }` (`start`: the body's offset). */
// ponytail: one-pass tokenizer; a 3.12 f-string that nests its own quote kind ends early. Use Python's
// tokenize module if that ever hides SQL.
function pythonTokens(text) {
  const parts = [], strings = [];
  let i = 0, lastCode = "";
  while (i < text.length) {
    const t = tokenAt(text, i);
    const piece = text.slice(i, t.end);
    parts.push(t.code ? piece : blank(piece));
    if (t.quote) {
      strings.push({ start: t.start, body: text.slice(t.start, t.close), doc: isDocstring(text, i, lastCode) });
      lastCode = t.quote.charAt(0);
    } else if (t.code && piece.trim()) {
      lastCode = piece;
    }
    i = t.end;
  }
  return { code: parts.join(""), strings };
}

/** The findings in one file (`rel`: its path from the repository root), as "path:line: what" lines. */
export function scanFile(rel, text) {
  const { code, strings } = pythonTokens(text);
  const hits = [];
  const lineOf = (offset) => text.slice(0, offset).split("\n").length;
  if (!DRIVER_OK.has(rel)) {
    code.split("\n").forEach((line, i) => {
      if (DRIVER_IMPORT.test(line)) hits.push(`${rel}:${i + 1}: driver import: ${line.trim()}`);
    });
  }
  if (SQL_OK.has(rel)) return hits;
  for (const s of strings.filter((s) => !s.doc)) {
    for (const [label, re] of KEYWORDS) {
      const m = re.exec(s.body);
      if (m) hits.push(`${rel}:${lineOf(s.start + m.index)}: ${label} in a string`);
    }
  }
  return hits;
}

function main() {
  const root = join(import.meta.dirname, "..");
  const run = (cmd, args) => execFileSync(cmd, args, { cwd: root, encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] });
  const scanned = (f) => (f.startsWith("agent/src/") && f.endsWith(".py")) || /^agent\/[^/]+\.py$/.test(f);
  if (process.argv.includes("--hook")) {
    const changed = run("git", ["diff", "--name-only", "HEAD"]) + run("git", ["ls-files", "--others", "--exclude-standard", "agent"]);
    if (!changed.split("\n").some(scanned)) process.exit(0);
  }
  const files = [
    ...sourceFiles(join(root, "agent", "src"), /\.py$/, root),
    ...readdirSync(join(root, "agent")).filter((n) => n.endsWith(".py")).map((n) => ({ path: join(root, "agent", n), rel: `agent/${n}` })),
  ];
  const hits = files.flatMap(({ path, rel }) => scanFile(rel, readFileSync(path, "utf8")));
  if (!hits.length) {
    console.log("check-db-portability: OK");
    return;
  }
  console.error(
    `Engine-specific database code outside agent/src/db/ -- use src.db.pool and src.db.dialect, %s placeholders and\n` +
      `ANSI SQL (${hits.length} finding(s)):\n  ${hits.join("\n  ")}`,
  );
  if (!process.argv.includes("--warn")) process.exit(process.argv.includes("--hook") ? 2 : 1);
}

if (process.argv[1] === import.meta.filename) main();
