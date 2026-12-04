// node --test scripts/license-policy.test.mjs -- the gate's exception forms on a synthetic SBOM.
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";

const gate = new URL("./license-policy.mjs", import.meta.url).pathname.replace(/^\/([A-Za-z]:)/, "$1");
const pkg = (name, license, purl) => ({
  SPDXID: name, name, versionInfo: "1", licenseDeclared: license,
  externalRefs: [{ referenceType: "purl", referenceLocator: purl }],
});
function run(packages) {
  const dir = mkdtempSync(join(tmpdir(), "lic-"));
  const policy = {
    permissive: ["MIT"], copyleft_process: ["GPL-2.0-only"], forbidden: ["BUSL-1.1"],
    exceptions: [
      { name: "*", purl_prefix: "pkg:deb/ubuntu/", version_range: "*", class: "copyleft_process", any_expression: true },
      { name: "tool", version_range: "*", class: "copyleft_process" },
    ],
  };
  writeFileSync(join(dir, "p.json"), JSON.stringify(policy));
  writeFileSync(join(dir, "s.json"), JSON.stringify({ packages }));
  try {
    return { code: 0, out: execFileSync("node", [gate, join(dir, "s.json"), "--policy", join(dir, "p.json")], { encoding: "utf8" }) };
  } catch (e) {
    return { code: e.status, out: e.stdout };
  }
}

test("a distro package passes whatever its copyright file says, unless an id is forbidden", () => {
  const ok = run([pkg("libc6", "GPL-2.0-only AND LicenseRef-abc123 AND LicenseRef-GAP", "pkg:deb/ubuntu/libc6@1")]);
  assert.equal(ok.code, 0, ok.out);
  const bad = run([pkg("odd", "MIT AND BUSL-1.1", "pkg:deb/ubuntu/odd@1")]);
  assert.equal(bad.code, 1);
  assert.match(bad.out, /odd@1: .*forbidden: BUSL-1.1/);
});

test("outside the distro rule an unknown id still fails, and a named copyleft exception passes", () => {
  assert.equal(run([pkg("npmthing", "LicenseRef-abc123", "pkg:npm/npmthing@1")]).code, 1);
  assert.equal(run([pkg("tool", "GPL-2.0-only", "pkg:pypi/tool@1")]).code, 0);
  assert.equal(run([pkg("other", "GPL-2.0-only", "pkg:pypi/other@1")]).code, 1, "copyleft needs its own exception");
});
