#!/usr/bin/env node
// One look across the whole app (docs/brand/DESIGN.md Part II). Every screen is built from the same
// tokens and roles, so nothing in src/ may style a surface, a control or a status by hand:
//
//   palette   raw Tailwind palette colour (bg-red-50, text-amber-900, border-slate-200, text-white...)
//             -> semantic tokens: bg-card / text-muted-foreground / text-danger / bg-warning-tint ...
//   literal   colour literal in code (#hex, rgb(), hsl(), oklch())  -> a CSS variable from globals.css
//   box       hand-rolled bordered box (`rounded-* ... border`)      -> ui-panel / ui-inset / ui-input /
//             ui-button / ui-button-primary / ui-notice-<tone>  (defined once in src/app/globals.css)
//   px        arbitrary px value over a 2px hairline ([13px])        -> rem
//   type      off-scale type (text-base, text-xl+, text-[..], font-bold) -> a role from src/lib/typography.ts
//   style     a `style` prop: server-rendered, it is a style attribute the app's CSP blocks (src/proxy.ts)
//             -> a class, or a computed value through styleRef (src/lib/style-ref.ts)
//   target    a <button> / role="button" whose className carries no control role -> ui-button /
//             ui-button-primary / ui-button-danger / ui-button-ghost / ui-button-link / ui-tab /
//             ui-chip / ui-input (each a 24px minimum target, WCAG 2.2 AA 2.5.8). A className that
//             names a constant passes when that constant's definition carries a role (a Record:
//             every value must).
//
// Allowlist = a per-line marker, so a NEW violation in an already-allowlisted file is still caught:
//   const CARD = "rounded-2xl border ..."; // design-ok: <why this one is different>
// (or the marker on the line directly above, for JSX). Comment-only lines are ignored.
//
//   node scripts/check-design-system.mjs          # always runs
//   node scripts/check-design-system.mjs --hook   # Stop hook: skip unless src/ changed
import { execFileSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { sourceFiles } from "./lib/source-files.mjs";

const root = join(import.meta.dirname, "..");
if (process.argv.includes("--hook")) {
  const run = (args) => execFileSync("git", args, { cwd: root, encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] });
  const changed = run(["diff", "--name-only", "HEAD"]) + run(["ls-files", "--others", "--exclude-standard", "src"]);
  if (!changed.split("\n").some((f) => f.startsWith("src/"))) process.exit(0);
}

const HUES = "slate|gray|zinc|neutral|stone|red|orange|amber|yellow|lime|green|emerald|teal|cyan|sky|blue|indigo|violet|purple|fuchsia|pink|rose";
const UTIL = "bg|text|border|ring|fill|stroke|from|to|via|divide|outline|decoration|accent|caret|shadow|placeholder";
// A rule matches a line when any of its patterns does.
const RULES = {
  palette: [new RegExp(`(?<![\\w-])(${UTIL})-((${HUES})-\\d{2,3}|white|black)(?![\\w-])`)],
  literal: [/#[0-9a-fA-F]{6}\b/, /#[0-9a-fA-F]{3}\b(?![\w-])/, /\b(rgba?|hsla?|oklch|oklab)\(/],
  px: [/\[[^\]\s]*?(?<![\d.])(?:[3-9]|[1-9]\d+)(?:\.\d+)?px[^\]\s]*\]/],
  type: [
    /(?<![\w:-])(?:[a-z-]+:)*text-(base|xl|[2-9]xl|\[[\d.]+(rem|px|em)\])(?![\w-])/,
    /(?<![\w:-])(?:[a-z-]+:)*font-(thin|extralight|light|bold|extrabold|black)(?![\w-])/,
  ],
  style: [/(?<![\w-])style=\{/],
};
// Brand chrome and the marketing page set their own display type (DESIGN.md §5, §21); the role
// module defines the scale. Only the `type` rule is relaxed there.
const TYPE_EXEMPT = new Set(["src/app/(boxed)/page.tsx", "src/components/WorkspaceHeader.tsx", "src/components/BrandFooter.tsx", "src/lib/typography.ts"]);
const FIX = {
  palette: "use a semantic token (bg-card, text-muted-foreground, text-danger, bg-warning-tint, ...)",
  literal: "use a CSS variable from src/app/globals.css",
  box: "use ui-panel / ui-inset / ui-input / ui-button / ui-button-primary / ui-notice-<tone>",
  px: "use rem",
  type: "use a role from src/lib/typography.ts (or text-xs / text-sm)",
  style: "use a class, or styleRef (src/lib/style-ref.ts) for a computed value: the CSP blocks style attributes",
};

// `box`: one class string holding both an unprefixed radius and an unprefixed full border.
const isBox = (line) =>
  (line.match(/["'`][^"'`]*["'`]/g) ?? []).some((str) => {
    const tokens = str.slice(1, -1).split(/[\s${}]+/);
    return tokens.some((t) => /^rounded-(sm|md|lg|xl|[23]xl)$/.test(t)) && tokens.includes("border");
  });

const hits = [];
for (const { path, rel } of sourceFiles(join(root, "src"), /\.(ts|tsx)$/, root)) {
  const lines = readFileSync(path, "utf8").split("\n");
  lines.forEach((line, i) => {
    const t = line.trim();
    if (/^(\/\/|\*|\/\*|\{\/\*)/.test(t) || line.includes("design-ok") || (lines[i - 1] ?? "").includes("design-ok")) return;
    const code = line.replace(/\s\/\/.*$/, "");
    for (const [rule, patterns] of Object.entries(RULES)) {
      if (rule === "type" && TYPE_EXEMPT.has(rel)) continue;
      if (patterns.some((re) => re.test(code))) hits.push(`${rel}:${i + 1}: [${rule}] ${FIX[rule]}\n      ${t.slice(0, 160)}`);
    }
    if (isBox(code)) hits.push(`${rel}:${i + 1}: [box] ${FIX.box}\n      ${t.slice(0, 160)}`);
  });
}

// ── target: every button carries a control role ──────────────────────────────────────────────────
const CONTROL_ROLE = /\bui-(input|button(-primary|-danger|-ghost|-link)?|tab|chip)\b/;

const QUOTES = new Set(['"', "'", "`"]);
/** How each bracket moves the nesting depth. */
const DEPTH = new Map([["{", 1], ["[", 1], ["(", 1], ["}", -1], ["]", -1], [")", -1]]);

/** From index i, the text up to and including the first character outside a quoted string that
 * `stop` accepts (it sees every such character, in order); the rest of s when none does. */
function scanOutsideQuotes(s, i, stop) {
  let quote = null;
  for (let j = i; j < s.length; j++) {
    const c = s[j];
    if (quote) {
      if (c === quote && s[j - 1] !== "\\") quote = null;
    } else if (QUOTES.has(c)) {
      quote = c;
    } else if (stop(c)) {
      return s.slice(i, j + 1);
    }
  }
  return s.slice(i);
}

/** The text from index i up to the end of a balanced `{...}` or a quoted string (quote-aware). */
function balanced(s, i) {
  const open = s[i];
  if (QUOTES.has(open)) return s.slice(i, s.indexOf(open, i + 1) + 1);
  let depth = 0;
  return scanOutsideQuotes(s, i, (c) => {
    if (!DEPTH.has(c)) return false;
    depth += DEPTH.get(c);
    return DEPTH.get(c) < 0 && depth === 0;
  });
}

/** A JSX opening tag starting at i: up to the first `>` outside braces and strings. */
function openingTag(s, i) {
  let depth = 0;
  return scanOutsideQuotes(s, i, (c) => {
    if (c === "{") depth++;
    else if (c === "}") depth--;
    else return c === ">" && depth === 0;
    return false;
  });
}

// Block comments (JSDoc mentioning "<button>") and comment-only lines, blanked with newlines kept.
const stripComments = (s) =>
  s
    .replace(/(^|[\s{(])\/\*[\s\S]*?\*\//g, (m, lead) => lead + m.slice(lead.length).replace(/[^\n]/g, " "))
    .replace(/^[ \t]*\/\/.*$/gm, "");

// `const NAME = <value>` definitions, per file and across src/ (an exported Record such as
// REVIEW_ACTION_CLASS is used in other files). ponytail: a name defined in two files resolves to
// the last one walked; fine while constant names stay distinct.
const defs = new Map();
function definitions(s) {
  const local = new Map();
  for (const m of s.matchAll(/\bconst\s+([A-Za-z_]\w*)\s*(?::[^=]+?)?=\s*/g)) {
    const start = m.index + m[0].length;
    const eol = s.indexOf("\n", start);
    const lineEnd = eol === -1 ? undefined : eol;
    const value = /["'`{[(]/.test(s[start]) ? balanced(s, start) : s.slice(start, lineEnd);
    local.set(m[1], value);
  }
  return local;
}

/** The code of an expression without string-literal text: `${...}` interiors of a template stay. */
function codeOf(expr) {
  let out = "";
  let i = 0;
  while (i < expr.length) {
    const c = expr[i];
    if (c === '"' || c === "'") {
      const close = expr.indexOf(c, i + 1);
      if (close === -1) break; // an unterminated literal: nothing after it is code
      i = close + 1;
    } else if (c === "`") {
      const template = templateCode(expr, i + 1);
      out += template.code;
      i = template.next;
    } else {
      out += c;
      i++;
    }
  }
  return out;
}

/** The code inside a template literal whose text starts at i (its `${...}` interiors), and the
 * index just past its closing backtick. */
function templateCode(expr, i) {
  let code = "";
  while (i < expr.length && expr[i] !== "`") {
    if (expr[i] === "$" && expr[i + 1] === "{") {
      const inner = balanced(expr, i + 1);
      code += ` ${codeOf(inner.slice(1, -1))} `;
      i += inner.length + 1;
    } else i++;
  }
  return { code, next: i + 1 }; // past the closing backtick
}

function hasRole(expr, local) {
  if (CONTROL_ROLE.test(expr)) return true;
  for (const name of new Set(codeOf(expr).match(/\b[A-Za-z_]\w*\b/g) ?? [])) {
    const def = local.get(name) ?? defs.get(name);
    if (!def) continue;
    const strings = def.trim().startsWith("{") ? def.match(/["'`][^"'`]*["'`]/g) ?? [] : [def];
    if (strings.length && strings.every((v) => CONTROL_ROLE.test(v))) return true;
  }
  return false;
}

const sources = [];
for (const { path, name, rel } of sourceFiles(join(root, "src"), /\.tsx?$/, root)) {
  if (/\.test\./.test(name)) continue;
  const text = stripComments(readFileSync(path, "utf8"));
  const local = definitions(text);
  for (const [k, v] of local) defs.set(k, v);
  if (name.endsWith(".tsx")) sources.push({ rel, text, raw: readFileSync(path, "utf8"), local });
}
for (const { rel, text, raw, local } of sources) {
  const rawLines = raw.split("\n");
  for (const m of text.matchAll(/<button\b|<[A-Za-z][\w.]*\b(?=[^>]*\brole=["']button["'])/g)) {
    const tag = openingTag(text, m.index);
    if (m[0] !== "<button" && !/\brole=["']button["']/.test(tag)) continue;
    const line = text.slice(0, m.index).split("\n").length;
    const span = rawLines.slice(Math.max(0, line - 2), line - 1 + tag.split("\n").length).join("\n");
    if (span.includes("design-ok")) continue;
    const at = tag.search(/\bclassName=/);
    const expr = at === -1 ? "" : balanced(tag, at + "className=".length);
    if (!hasRole(expr, local)) {
      hits.push(`${rel}:${line}: [target] give the control a role (ui-button / ui-button-primary / ui-button-danger / ui-button-ghost / ui-button-link / ui-tab / ui-chip): each is a 24px minimum target\n      ${(expr || "(no className)").replace(/\s+/g, " ").slice(0, 160)}`);
    }
  }
}

if (hits.length) {
  console.error(
    `Hand-rolled styling in src/ -- every screen must use the shared tokens and roles (docs/brand/DESIGN.md Part II,\n` +
      `src/app/globals.css "Design roles", src/lib/typography.ts). For a genuine exception add "// design-ok: <reason>"\n` +
      `on that line or the line above:\n  ${hits.join("\n  ")}`,
  );
  process.exit(process.argv.includes("--hook") ? 2 : 1);
}
console.log("check-design-system: OK");
