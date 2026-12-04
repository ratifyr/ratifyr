#!/usr/bin/env node
// Telemetry opt-out parity gate (design §R, docs/superpowers/plans/2026-11-06-telemetry-optout.md).
//
// telemetry-optouts.env is the one list. This checks, with no dependencies:
//   1. every KEY=VALUE in the list is set, with the same value, in every consumer that exists:
//      each stage of the three Dockerfiles (a stage built FROM an earlier stage inherits its ENV),
//      the top-level `env:` of each workflow whose runners build, scan or run the pipeline;
//   1b. every service in docker-compose.yml takes the list itself (`env_file: [telemetry-optouts.env]`);
//   2. no consumer sets a key the list marks `# absent:` (opt-in telemetry that must stay off);
//   3. every tool a Dockerfile installs -- `ARG <ID>_VERSION|_MAJOR`, `npm install -g`, `pip install` --
//      has a row (`# tools:` or `# none:`), so a new tool cannot arrive without its opt-out.
//
// Usage: node scripts/check-telemetry-env.mjs [--root DIR]      the gate (exit 1 on any problem)
//        node scripts/check-telemetry-env.mjs --print           the Dockerfile ENV block and YAML env block
//        node scripts/check-telemetry-env.mjs --env-dump FILE   check a KEY=VALUE dump (NUL- or newline-
//                                                               separated), e.g. /etc/aidw/image.env or `env`
import { readFileSync } from "node:fs";
import { join } from "node:path";

const DOCKERFILES = ["Dockerfile", "agent/Dockerfile", "agent/sandbox-image/Dockerfile"];
const WORKFLOWS = [".github/workflows/ci.yml", ".github/workflows/release.yml", ".github/workflows/release-l2.yml", ".github/workflows/tools-lock-bump.yml"];
// The self-host stack (Phase 10). Its services read telemetry-optouts.env directly, so it is checked
// by reference rather than by restated values -- and .env.selfhost.example is not a consumer at all.
const COMPOSE = "docker-compose.yml";

const args = process.argv.slice(2);
const flag = (name) => { const i = args.indexOf(name); return i >= 0 ? args[i + 1] : undefined; };
const ROOT = flag("--root") ?? new URL("..", import.meta.url).pathname.replace(/^\/([A-Za-z]:)/, "$1");

// The text after a `# tag:` comment's colon, leading whitespace dropped: what `^#\s*tag:\s*(.+)$`
// captured, without its backtracking between `\s*` and `.+` (quadratic on a long run). null when the
// line is not that tag, or the value holds a line terminator (`.` never matched one).
function tagValue(line, prefix) {
  const m = line.match(prefix);
  if (!m) return null;
  const rest = line.slice(m[0].length).trimStart();
  return rest && !/[\n\r\u2028\u2029]/.test(rest) ? rest : null;
}

export function parseList(text) {
  const list = { keys: new Map(), tools: new Set(), absent: new Set() };
  for (const raw of text.split(/\r?\n/)) parseListLine(raw.trim(), list);
  return list;
}

// One line of the list: a `# tools:` / `# none:` tag adds tool ids, a `# absent:` tag adds keys that
// must not be set, and KEY=VALUE adds a key.
function parseListLine(line, { keys, tools, absent }) {
  const toolIds = tagValue(line, /^#\s*(?:tools|none):/);
  if (toolIds !== null) {
    for (const id of toolIds.split(" -- ")[0].split(",")) if (id.trim()) tools.add(id.trim());
    return;
  }
  const absentKeys = tagValue(line, /^#\s*absent:/);
  if (absentKeys !== null) {
    for (const k of absentKeys.split(/\s+/)) if (k) absent.add(k);
    return;
  }
  const m = line.match(/^([A-Za-z_]\w*)=(.*)$/);
  if (m) keys.set(m[1], m[2]);
}

// Dockerfile -> [{name, from, env: Map, text}] with continuation lines joined per instruction.
export function dockerStages(text) {
  const instrs = text.replace(/\\\r?\n/g, " ").split(/\r?\n/).map((l) => l.trim()).filter((l) => l && !l.startsWith("#"));
  const stages = [];
  for (const ins of instrs) {
    const [op, ...rest] = ins.split(/\s+/);
    if (op.toUpperCase() === "FROM") {
      stages.push(fromStage(rest, stages));
    } else if (stages.length) {
      const st = stages[stages.length - 1];
      st.text += ins + "\n";
      if (op.toUpperCase() === "ENV") addEnv(st.env, rest.join(" "));
    }
  }
  return stages;
}

// FROM [--flag=value ...] image [AS name]: skip leading --flags (never the last token), then the
// image, then `AS name` when present. A stage FROM an earlier stage starts with that stage's env.
function fromStage(rest, stages) {
  const image = rest.slice(0, -1).findIndex((t) => !(t.length > 2 && t.startsWith("--")));
  const [from, as, alias] = rest.slice(image === -1 ? Math.max(rest.length - 1, 0) : image);
  const name = /^as$/i.test(as ?? "") && alias ? alias : undefined;
  const parent = stages.find((s) => s.name && s.name === from);
  return { name, from, env: new Map(parent ? parent.env : []), text: "" };
}

// The KEY=VALUE pairs of one ENV instruction's body, unquoted, into `env`.
function addEnv(env, body) {
  // Each run of word characters is tried once, from its start (leading digits skipped, as the
  // old `[A-Za-z_]` start did): starting at every position inside a run was quadratic.
  for (const [, key, value] of body.matchAll(/(?<!\w)\d*([A-Za-z_]\w*)=("[^"]*"|'[^']*'|\S*)/g)) {
    env.set(key, value.replace(/^(["'])(.*)\1$/, "$2"));
  }
}

// The top-level `env:` mapping of a workflow (two-space keys under a column-0 `env:`).
export function workflowEnv(text) {
  const env = new Map();
  let inEnv = false;
  for (const line of text.split(/\r?\n/)) {
    if (/^env:\s*$/.test(line)) { inEnv = true; continue; }
    if (inEnv) {
      if (/^\S/.test(line)) break;
      // `:\s*(.*?)\s*$` captured the trimmed value; its lazy middle against `\s*$` was quadratic.
      const m = line.match(/^ {2}([A-Za-z_]\w*):/);
      const value = m ? line.slice(m[0].length).trim() : "";
      if (m && !/[\n\r\u2028\u2029]/.test(value)) env.set(m[1], value.replace(/^(["'])(.*)\1$/, "$2"));
    }
  }
  return env;
}

// Generic KEY=VALUE / KEY: VALUE presence, for env files and compose (any position), one line at a
// time: an optionally quoted value with no quote or `#` inside. The old multiline regex let `\s*`
// cross line ends, so `environment:` swallowed the next line as its value and that line's key was
// never seen; it was also quadratic on long whitespace runs.
export function looseEnv(text) {
  const env = new Map();
  for (const line of text.split(/\r?\n/)) {
    const m = line.match(/^[\s-]*([A-Za-z_]\w*)\s*[:=]/);
    if (!m) continue;
    let value = line.slice(m[0].length).trim();
    if (/^["']/.test(value)) value = value.slice(1);
    if (/["']$/.test(value)) value = value.slice(0, -1);
    if (!/["'#\r\n]/.test(value)) env.set(m[1], value);
  }
  return env;
}

// Each service under compose's top-level `services:` -> whether its block names telemetry-optouts.env
// outside a comment (two-space service keys, the layout docker-compose.yml uses).
export function composeServices(text) {
  const services = new Map();
  let inServices = false, current = null;
  for (const line of text.split(/\r?\n/)) {
    if (/^services:\s*$/.test(line)) { inServices = true; continue; }
    if (!inServices) continue;
    if (/^[^\s#]/.test(line)) break;
    const hash = line.indexOf("#");
    const bare = hash < 0 ? line : line.slice(0, hash);
    const m = bare.match(/^ {2}([A-Za-z0-9_.-]+):\s*$/);
    if (m) { current = m[1]; services.set(current, false); continue; }
    if (current && bare.includes("telemetry-optouts.env")) services.set(current, true);
  }
  return services;
}

// A package spec without its version, specifier and extras: what `.replace(/(?<=.)@[^/]*$/, "")
// .replace(/[=<>!~].*$/, "").replace(/\[.*\]$/, "")` gave (a token holds no whitespace, so no line
// terminator), without regexes that re-tried every `@` and `[` (quadratic).
function withoutVersion(tok) {
  const at = tok.indexOf("@", Math.max(1, tok.lastIndexOf("/") + 1));
  if (at >= 0) tok = tok.slice(0, at);
  const spec = tok.search(/[=<>!~]/);
  if (spec >= 0) tok = tok.slice(0, spec);
  const bracket = tok.indexOf("[");
  if (tok.endsWith("]") && bracket >= 0 && bracket < tok.length - 1) tok = tok.slice(0, bracket);
  return tok;
}

// Tool ids a Dockerfile installs.
export function installedTools(text) {
  const ids = new Set();
  for (const m of text.matchAll(/^ARG\s+([A-Z][A-Z0-9_]*?)_(VERSION|MAJOR)\b/gm)) ids.add(m[1].toLowerCase().replace(/_/g, "-"));
  const joined = text.split(/\r?\n/).filter((l) => !l.trim().startsWith("#")).join("\n").replace(/\\\r?\n/g, " ");
  for (const m of joined.matchAll(/\b(npm (?:install|i)\s+(?:-g|--global)|pip3? install|pipx install)\b([^;&|\n]*)/g)) {
    for (let tok of m[2].trim().split(/\s+/)) {
      tok = tok.replace(/^["']|["']$/g, "");
      if (!tok || tok.startsWith("-") || tok.startsWith("$")) continue;
      tok = withoutVersion(tok);
      if (tok && (!tok.includes("/") || tok.startsWith("@"))) ids.add(tok);
    }
  }
  return ids;
}

function checkEnv(where, env, keys, absent, problems) {
  for (const [k, v] of keys) {
    if (!env.has(k)) problems.push(`${where}: missing ${k}=${v}`);
    else if (env.get(k) !== v) problems.push(`${where}: ${k}=${env.get(k)} (the list says ${v})`);
  }
  for (const k of absent) if (env.has(k)) problems.push(`${where}: sets ${k}, which must stay unset`);
}

export function check(root) {
  const list = parseList(readFileSync(join(root, "telemetry-optouts.env"), "utf8"));
  const problems = [];
  for (const f of DOCKERFILES) {
    const text = readFileSync(join(root, f), "utf8");
    // A stage with no instruction after its FROM -- a named build-context placeholder (`FROM scratch AS
    // x`) or an alias of a pinned image whose files are only copied (`FROM ${CODESCAN_IMAGE} AS
    // codescan`) -- has no process for an environment to reach. An empty `FROM scratch` that runs
    // nothing is skipped too.
    const runs = (st) => st.text !== "" && !(st.from.toLowerCase() === "scratch" && !/^RUN\s/im.test(st.text));
    dockerStages(text).forEach((st, i) => runs(st) && checkEnv(`${f} stage ${st.name ?? i}`, st.env, list.keys, list.absent, problems));
    for (const id of installedTools(text)) if (!list.tools.has(id)) problems.push(`${f}: installs "${id}" but telemetry-optouts.env has no "# tools:" or "# none:" row for it`);
  }
  for (const f of WORKFLOWS) checkEnv(`${f} top-level env`, workflowEnv(readFileSync(join(root, f), "utf8")), list.keys, list.absent, problems);
  const compose = readFileSync(join(root, COMPOSE), "utf8");
  const services = composeServices(compose);
  if (!services.size) problems.push(`${COMPOSE}: no services found under a top-level services: key`);
  for (const [name, takesList] of services) if (!takesList) problems.push(`${COMPOSE}: service ${name} does not take env_file telemetry-optouts.env`);
  const composeEnv = looseEnv(compose);
  for (const k of list.absent) if (composeEnv.has(k)) problems.push(`${COMPOSE}: sets ${k}, which must stay unset`);
  return { problems, list };
}

function main() {
  if (args.includes("--print")) {
    const { keys } = parseList(readFileSync(join(ROOT, "telemetry-optouts.env"), "utf8"));
    const entries = [...keys];
    console.log("# Dockerfile:\n# Vendor telemetry and update checks off (telemetry-optouts.env; scripts/check-telemetry-env.mjs)\nENV " +
      entries.map(([k, v]) => `${k}=${v}`).join(" \\\n    "));
    console.log("\n# workflow:\nenv:\n" + entries.map(([k, v]) => `  ${k}: "${v}"`).join("\n"));
    return;
  }
  const dump = flag("--env-dump");
  if (dump) {
    const { keys, absent } = parseList(readFileSync(join(ROOT, "telemetry-optouts.env"), "utf8"));
    const env = new Map(readFileSync(dump, "utf8").split(/[\0\n]/).filter((l) => l.includes("=")).map((l) => [l.slice(0, l.indexOf("=")), l.slice(l.indexOf("=") + 1)]));
    const problems = [];
    checkEnv(dump, env, keys, absent, problems);
    for (const p of problems) console.error(p);
    if (problems.length) process.exit(1);
    console.log(`check-telemetry-env: ${dump} carries all ${keys.size} opt-outs`);
    return;
  }
  const { problems, list } = check(ROOT);
  for (const p of problems) console.error(p);
  if (problems.length) {
    console.error(`check-telemetry-env: ${problems.length} problem(s). Fix the consumer, or add the tool's row to telemetry-optouts.env.`);
    process.exit(1);
  }
  console.log(`check-telemetry-env: OK (${list.keys.size} keys in ${DOCKERFILES.length} Dockerfiles and ${WORKFLOWS.length} workflow; every ${COMPOSE} service takes the list)`);
}

if (import.meta.url === `file://${process.argv[1]?.replace(/\\/g, "/").replace(/^([A-Za-z]:)/, "/$1")}` || process.argv[1]?.endsWith("check-telemetry-env.mjs")) main();
