#!/usr/bin/env node
// .github/scan-policy.json (what CI's dogfood job scores with) must equal the policy the owner approved:
// the first ```json block of the applied record. A scope added to one and not the other turns this red.
// The record lives in the private ratifyr/ops repository, whose quality workflow runs this script
// against ratifyr's main and dev.
// Usage: node scripts/check-scan-policy.mjs [policy.json] [record.md]
import { readFileSync } from "node:fs";
import { isDeepStrictEqual } from "node:util";

const [policyPath = ".github/scan-policy.json", recordPath = "docs/superpowers/measurements/2026-11-21-ratifyr-scan-policy-proposal.md"] =
  process.argv.slice(2);
const record = readFileSync(recordPath, "utf8").replace(/\r\n/g, "\n");
const block = /```json\n([\s\S]*?)\n```/.exec(record);
if (!block) {
  console.error(`check-scan-policy: no \`\`\`json block in ${recordPath}`);
  process.exit(1);
}
const approved = JSON.parse(block[1]);
const committed = JSON.parse(readFileSync(policyPath, "utf8"));
if (!isDeepStrictEqual(committed, approved)) {
  console.error(`check-scan-policy: ${policyPath} differs from the approved policy in ${recordPath}. Change both together, with the owner's approval.`);
  process.exit(1);
}
console.log(`check-scan-policy: OK (${approved.scopes.length} scopes)`);
