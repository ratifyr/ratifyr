#!/usr/bin/env node
// Usage: node scripts/license-policy.mjs <sbom.spdx.json> [--policy license-policy.json]
// Every SBOM package must classify under the policy: permissive passes; copyleft_process and
// proprietary-granted need a matching exceptions entry (name + version range); forbidden, unknown
// SPDX ids and packages with no license fail by name. Exit 1 on any failure. Node stdlib only.
// An exceptions name ending in "*" matches by prefix (one entry for a family of platform packages), and
// an entry with "purl_prefix" matches every package whose purl starts with it (a distro's packages);
// names in "self" (the product's own packages) and the document's root are not third-party components.
// An exception with "any_expression": true accepts whatever expression the package declares, except a
// forbidden id: for distro packages, whose expressions come from Debian copyright files (many
// LicenseRef-* spellings); the distro's archive policy and the shipped copyright files cover them.
import { readFileSync } from "node:fs";

const args = process.argv.slice(2);
const sbomPath = args.find((a) => !a.startsWith("--"));
const policyPath = args.includes("--policy") ? args[args.indexOf("--policy") + 1] : new URL("../license-policy.json", import.meta.url);
if (!sbomPath) { console.error("usage: license-policy.mjs <sbom.spdx.json> [--policy file]"); process.exit(2); }
const policy = JSON.parse(readFileSync(policyPath, "utf8"));
const sbom = JSON.parse(readFileSync(sbomPath, "utf8"));
const classes = { permissive: new Set(policy.permissive), copyleft_process: new Set(policy.copyleft_process), forbidden: new Set(policy.forbidden) };
const matchRange = (range, version) => range === "*" || range === version || (range.endsWith("*") && version.startsWith(range.slice(0, -1)));
const matchName = (pattern, name) => pattern === name || (pattern.endsWith("*") && name.startsWith(pattern.slice(0, -1)));
const exception = (name, version, purl) => policy.exceptions.find((e) =>
  (e.purl_prefix ? purl.startsWith(e.purl_prefix) : matchName(e.name, name ?? "")) && matchRange(e.version_range, version ?? ""));
const purlOf = (p) => (p.externalRefs ?? []).find((r) => r.referenceType === "purl")?.referenceLocator ?? "";
const self = new Set(policy.self ?? []);
function classify(id) {
  if (classes.forbidden.has(id)) return "forbidden";
  if (classes.permissive.has(id)) return "permissive";
  if (classes.copyleft_process.has(id)) return "copyleft_process";
  return "unknown";
}
// SPDX expressions: ids separated by AND / OR (WITH stays attached to its id); OR = any alternative passes.
// The separator is matched only from the start of a whitespace run: a match can only begin there, and
// re-trying it from each position inside a long run was quadratic.
function ids(expr) {
  return expr.replace(/[()]/g, " ").split(/(?<!\s)\s+(?:AND|OR)\s+/).map((s) => s.trim()).filter(Boolean);
}
const failures = [];
const packages = sbom.packages ?? [];
// SPDX 2.3 tools name the root either in documentDescribes or as a DESCRIBES relationship (syft 1.x).
const root = sbom.documentDescribes?.[0]
  ?? (sbom.relationships ?? []).find((r) => r.spdxElementId === "SPDXRef-DOCUMENT" && r.relationshipType === "DESCRIBES")?.relatedSpdxElement;
for (const p of packages) {
  if ((root && p.SPDXID === root) || self.has(p.name)) continue; // the image / product itself
  const expr = (p.licenseConcluded && p.licenseConcluded !== "NOASSERTION" ? p.licenseConcluded : p.licenseDeclared) || "";
  const name = p.name, version = p.versionInfo;
  const exc = exception(name, version, purlOf(p));
  if (!expr || expr === "NOASSERTION" || expr === "NONE") {
    if (exc && exc.class === "proprietary-granted") continue;
    failures.push(`${name}@${version}: no license in SBOM`);
    continue;
  }
  const list = ids(expr);
  if (exc?.any_expression) {
    const bad = list.filter((id) => classify(id) === "forbidden");
    if (bad.length) failures.push(`${name}@${version}: ${expr} (forbidden: ${bad.join(", ")})`);
    continue;
  }
  const isOr = /\bOR\b/.test(expr);
  const verdicts = list.map((id) => {
    const c = classify(id);
    if (c === "permissive") return true;
    if (c === "copyleft_process") return Boolean(exc && exc.class === "copyleft_process");
    return Boolean(exc && exc.class === "proprietary-granted"); // forbidden or unknown needs an explicit grant
  });
  const ok = isOr ? verdicts.some(Boolean) : verdicts.every(Boolean);
  const classes = list.map((id) => id + "=" + classify(id)).join(", ");
  if (!ok) failures.push(`${name}@${version}: ${expr} (${classes})${exc ? " [exception class mismatch]" : ""}`);
}
console.log(`${packages.length} packages checked, ${failures.length} failing`);
for (const f of failures) console.log("FAIL " + f);
process.exit(failures.length ? 1 : 0);
