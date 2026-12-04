#!/usr/bin/env node
// Public-tree guard (design §B): nothing tenant-, person- or machine-specific may reach the public
// repository. It scans every tracked or new file that the seed keeps (scripts/public-tree-delete-list.txt
// lists the paths the seed removes) for:
//   - values on the hashed denylist (scripts/public-tree-denylist.sha256): SHA-256 of the lowercased
//     value, so this repository never holds the literals -- personal emails, names, tenant and
//     subscription ids, private resource names;
//   - GUIDs that are not on the hashed allowlist (scripts/public-tree-allowlist.sha256: Azure built-in
//     role definitions, Microsoft first-party app ids, demo fixtures) and not obviously synthetic;
//   - user-profile paths (C:\Users\..., /Users/...);
//   - emails outside reserved/example domains;
//   - private Azure resource names (aidw-kv-*, aidw-nonprod-*, aidw-prod-*, aidwprodacr, aidw-acme-*).
// Denylisted values are reported by hash prefix only, never echoed. Exit 1 on any finding.
//
// Usage: node scripts/check-public-tree.mjs            the gate
//        node scripts/check-public-tree.mjs --hash V   print the line to add V to a hash list
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";

const root = new URL("..", import.meta.url).pathname.replace(/^\/([A-Za-z]:)/, "$1");
const sha = (v) => createHash("sha256").update(v.toLowerCase()).digest("hex");
const hashList = (p) => new Set(readFileSync(new URL(p, import.meta.url), "utf8").split(/\r?\n/).map((l) => l.split("#")[0].trim()).filter(Boolean));

if (process.argv[2] === "--hash") {
  console.log(`${sha(process.argv[3] ?? "")}  # <describe the value, never paste it>`);
  process.exit(0);
}

const SELF = ["scripts/check-public-tree.mjs", "scripts/public-tree-denylist.sha256", "scripts/public-tree-allowlist.sha256", "scripts/public-tree-delete-list.txt"];
// Generated from upstream license texts, which carry their authors' public emails and ids verbatim (and
// must): only the denylist, profile-path and resource-name rules apply there.
const THIRD_PARTY_TEXT = new Set(["THIRD-PARTY-NOTICES.md", "public/third-party-notices.txt"]);
const dropped = readFileSync(new URL("public-tree-delete-list.txt", import.meta.url), "utf8").split(/\r?\n/).map((l) => l.trim()).filter((l) => l && !l.startsWith("#"));
const deny = hashList("public-tree-denylist.sha256");
const allow = hashList("public-tree-allowlist.sha256");

const GUID = /\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b/gi;
// Domain = labels joined by single dots: a label character, then label characters or a dot that a
// label character follows (one repetition, no nested quantifier), then `.tld`.
const EMAIL = /\b[A-Za-z0-9._%+-]+@[A-Za-z0-9-](?:[A-Za-z0-9-]|\.(?=[A-Za-z0-9-]))*\.([A-Za-z]{2,})\b/g;
const PROFILE = /\b[A-Za-z]:[\\/]+Users[\\/]+[^\\/\s"'`]+|\/Users\/[^/\s"'`]+/g;
const RESOURCE = /\baidw-(?:kv|nonprod|prod|acme)-?[a-z0-9-]*|\baidwprodacr\b/g;
const TOKEN = /[A-Za-z0-9._%+@-]{4,}/g;
// Reserved / documentation domains (RFC 2606, RFC 6761) and no-reply addresses; file names like a@2x.png.
// Tested only against an EMAIL match, whose domain is already whole labels, so "after @ or a dot" is a
// label boundary.
const SAFE_EMAIL = /[@.](?:example(?:\.(?:com|org|net))?|test|local|invalid|localhost)$|@users\.noreply\.github\.com$|@anthropic\.com$|^hello@bancroftway\.com$/i; // the published company contact, never a personal address
const NOT_EMAIL_TLD = new Set(["png", "jpg", "jpeg", "svg", "webp", "gif", "ico", "js", "ts", "tsx", "mjs", "css", "md", "json", "py"]);
const synthetic = (g) => new Set(g.replace(/-/g, "")).size <= 3;
// `s.replace(/^[._-]+|[._-]+$/g, "")` without the regex, which re-scanned a punctuation run from
// each of its positions (quadratic on a long run).
export function trimPunctuation(s) {
  let start = 0;
  let end = s.length;
  while (start < end && "._-".includes(s.charAt(start))) start++;
  while (end > start && "._-".includes(s.charAt(end - 1))) end--;
  return s.slice(start, end);
}

export function scanText(text, report, { thirdParty = false } = {}) {
  text.split(/\r?\n/).forEach((line, i) => scanLine(line, i + 1, report, thirdParty));
}

function scanLine(line, at, report, thirdParty) {
  reportDenylisted(line, at, report);
  if (!thirdParty) reportIdentifiers(line, at, report);
  for (const m of line.match(PROFILE) ?? []) report(at, "user-profile path", m);
  for (const m of line.match(RESOURCE) ?? []) report(at, "private resource name", m);
}

function reportDenylisted(line, at, report) {
  for (const tok of new Set(line.match(TOKEN) ?? [])) {
    // A token can carry punctuation around the value (quotes are excluded already): try trimmed forms.
    for (const v of new Set([tok, trimPunctuation(tok)])) {
      if (deny.has(sha(v))) report(at, "denylisted value", `sha256 ${sha(v).slice(0, 12)}`);
    }
  }
}

// Unlisted GUIDs and emails (not checked in third-party license texts).
function reportIdentifiers(line, at, report) {
  for (const g of line.match(GUID) ?? []) {
    const h = sha(g);
    if (!deny.has(h) && !allow.has(h) && !synthetic(g)) report(at, "unlisted GUID", `${g.slice(0, 8)}… (allowlist it if public: --hash)`);
  }
  for (const m of line.matchAll(EMAIL)) {
    if (!NOT_EMAIL_TLD.has(m[1].toLowerCase()) && !SAFE_EMAIL.test(m[0]) && !deny.has(sha(m[0]))) report(at, "email", m[0]);
  }
}

function files() {
  const out = execFileSync("git", ["ls-files", "-z", "--cached", "--others", "--exclude-standard"], { cwd: root, maxBuffer: 1 << 28 }).toString("utf8");
  return out.split("\0").filter((f) => f && !SELF.includes(f) && !dropped.some((d) => (d.endsWith("/") ? f.startsWith(d) : f === d)));
}

function main() {
  const findings = [];
  for (const f of files()) {
    let buf;
    try { buf = readFileSync(`${root}/${f}`); } catch { continue; } // deleted in the working tree
    if (buf.subarray(0, 8192).includes(0)) continue; // binary: images get their own exif/strings pass
    scanText(buf.toString("utf8"), (line, kind, shown) => findings.push(`${f}:${line}: ${kind}: ${shown}`), { thirdParty: THIRD_PARTY_TEXT.has(f) });
  }
  for (const x of findings) console.error(x);
  if (findings.length) {
    console.error(`check-public-tree: ${findings.length} finding(s). Remove the value, replace it with a placeholder, or (public GUIDs only) allowlist it.`);
    process.exit(1);
  }
  console.log("check-public-tree: OK");
}

main();
