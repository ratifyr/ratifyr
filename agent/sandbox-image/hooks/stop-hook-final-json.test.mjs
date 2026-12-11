// Every Stop hook's block ends with lib/renudge.mjs's FINAL_JSON_LINE exactly once, and a JSON file
// the MODEL wrote that won't parse blocks, named with the parser's own line and column, instead of
// reading as empty (lib/model-json.mjs). Live 2026-10-19 (thread cbeaf19f): an unescaped quote in
// steps.json read as zero plan steps, check-plan-citations-stop blocked with "every criterion is
// uncited", and the model answered in prose instead of its final JSON -- a structured-output retry.
//
// The scan and the cases marked `deps: []` need nothing; the rest need bash, git, python3, bandit,
// mermaid-cli or a helper under /opt/aidw-hooks/, and are skipped where one is missing (a Windows
// dev box) -- run them in the sandbox image as `agent`, where all of them run.
//
// Run: `node --test agent/sandbox-image/hooks/stop-hook-final-json.test.mjs`
import { test } from "node:test";
import assert from "node:assert/strict";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";
import { readdirSync, readFileSync } from "node:fs";
import { spawnSync } from "node:child_process";
import { FINAL_JSON_LINE } from "./lib/renudge.mjs";
import { BLOCKS, COVERAGE_COMMANDS, LEDGER, MANIFEST, SPEC_DRAFT, STEPS, ledger, runHook, skipUnless } from "./fixtures/stop-hook-cases.mjs";

const HERE = dirname(fileURLToPath(import.meta.url));

function assertEndsWithFinalJsonOnce(r) {
  assert.equal(r.status, 2, `must block; status=${r.status} stderr=${r.stderr} fail-opens=${r.log}`);
  assert.ok(r.stderr.endsWith(`\n${FINAL_JSON_LINE}\n`), `must end with the final-JSON line: ${r.stderr}`);
  assert.equal(r.stderr.split(FINAL_JSON_LINE).length - 1, 1, `the final-JSON line exactly once: ${r.stderr}`);
}

test("every Stop hook that can block imports FINAL_JSON_LINE from lib/renudge.mjs, writes it, and never retypes it", () => {
  const files = [
    ...readdirSync(HERE).filter((f) => f.endsWith("-stop.mjs")),
    ...readdirSync(join(HERE, "lib")).filter((f) => f.endsWith(".mjs") && f !== "renudge.mjs").map((f) => `lib/${f}`),
  ];
  const blocking = files.filter((f) => readFileSync(join(HERE, f), "utf8").includes("process.exit(2)"));
  assert.ok(blocking.length >= 20, `expected the 19 Stop hooks and lib/model-json.mjs, found ${blocking}`);
  for (const f of files) {
    const src = readFileSync(join(HERE, f), "utf8");
    assert.ok(!src.includes(FINAL_JSON_LINE), `${f} retypes the final-JSON text -- import FINAL_JSON_LINE instead`);
    if (!blocking.includes(f)) continue;
    assert.match(src, /^import \{[^}]*\bFINAL_JSON_LINE\b[^}]*\} from "\.\/(lib\/)?renudge\.mjs";$/m, `${f} can exit 2 but does not import FINAL_JSON_LINE`);
    assert.ok(src.split("FINAL_JSON_LINE").length - 1 >= 2, `${f} imports FINAL_JSON_LINE but never writes it`);
  }
});

for (const c of BLOCKS) {
  test(`${c.label ?? c.hook}: a block ends with the final-JSON line exactly once`, { skip: skipUnless(c.deps) }, () => {
    const r = runHook(c);
    assertEndsWithFinalJsonOnce(r);
    assert.match(r.stderr, c.expect);
  });
}

// The live shape: a bare double quote inside a JSON string.
const BROKEN = '{"plan_steps": [{"id": "PS-1", "title": "the "quoted" word", "ac_ids": ["US-0001.1"]}]}';
const BROKEN_SPEC = '{"user_stories": [{"id": "US-0001", "narrative": "As a "user", I want notes"}]}';
const BROKEN_CONTRACT = '{"entries": [{"root": "", "command": "npx vitest run --coverage",}]}';

// Each hook that reads a model-written JSON file, with everything around it set up so that reading
// the broken file as empty would block on its downstream symptom (or pass) instead.
const UNPARSEABLE = [
  {
    // The live case: read as zero steps, the approved criterion below reads as uncited.
    hook: "check-plan-citations-stop.mjs", env: { AIDW_STAGE: "plan" }, broken: [STEPS],
    files: {
      [STEPS]: BROKEN, [MANIFEST]: JSON.stringify({ wireframes: [], diagrams: [] }), [LEDGER]: ledger(["US-0001.1"]),
      ".ai-dev-workflow/03-specification.approved.json": JSON.stringify({ user_stories: [{ id: "US-0001", acceptance_criteria: [{ id: "US-0001.1" }] }] }),
    },
  },
  {
    hook: "check-plan-schema-stop.mjs", env: { AIDW_STAGE: "plan" }, broken: [STEPS, MANIFEST],
    files: { [STEPS]: BROKEN, [MANIFEST]: '{\n  "diagrams": [{"name": "a",}]\n}' },
  },
  { hook: "check-diagram-render-stop.mjs", env: { AIDW_STAGE: "plan" }, broken: [MANIFEST], files: { [MANIFEST]: '{"diagrams": [{"name": "a" "kind": "er"}]}' } },
  { hook: "check-diagram-staleness-stop.mjs", env: { AIDW_STAGE: "plan" }, broken: [MANIFEST], files: { [MANIFEST]: '{"diagrams": [{"name": "a" "kind": "er"}]}' } },
  { hook: "check-ledger-sync-stop.mjs", env: { AIDW_STAGE: "specification" }, broken: [SPEC_DRAFT], files: { [SPEC_DRAFT]: BROKEN_SPEC } },
  { hook: "check-narrative-format-stop.mjs", env: { AIDW_STAGE: "specification" }, broken: [SPEC_DRAFT], files: { [SPEC_DRAFT]: BROKEN_SPEC } },
  {
    hook: "check-citation-drop-stop.mjs", env: { AIDW_STAGE: "specification" }, broken: [SPEC_DRAFT],
    files: { [SPEC_DRAFT]: BROKEN_SPEC, [LEDGER]: ledger(["US-0001.1", "US-0001.2", "US-0001.3", "US-0001.4"]) },
  },
  { hook: "check-coverage-stop.mjs", env: { AIDW_STAGE: "minimal-code-to-green" }, broken: [COVERAGE_COMMANDS], files: { [COVERAGE_COMMANDS]: BROKEN_CONTRACT } },
];

for (const c of UNPARSEABLE) {
  test(`${c.hook}: a model-written file that won't parse blocks, named with the parser's position`, () => {
    const r = runHook(c);
    assertEndsWithFinalJsonOnce(r);
    for (const path of c.broken) {
      assert.match(r.stderr, new RegExp(`${path.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")} is not valid JSON: .*line \\d+ column \\d+`), r.stderr);
      assert.ok(!r.log.includes(path), `a malformed model-written file is a block, not a fail-open: ${r.log}`);
    }
    // Nothing else is reported: no downstream symptom of reading the file as empty.
    const lines = r.stderr.split("\n").filter((l) => l && l !== FINAL_JSON_LINE);
    assert.equal(lines.filter((l) => l.includes("is not valid JSON")).length, c.broken.length, r.stderr);
    const others = lines.filter((l) => !l.includes("is not valid JSON"));
    assert.ok(others.every((l) => l.startsWith("A file you wrote this turn does not parse")), r.stderr);
  });
}

// python's json message for text, worded by this python3 (3.13 renamed the trailing-comma message), so
// the cases below hold the gate's own words on every python version.
function pythonJsonError(text) {
  const code = "import json, sys\ntry:\n    json.loads(sys.stdin.read())\nexcept ValueError as e:\n    print(e)";
  const r = spawnSync("python3", ["-I", "-c", code], { input: text, encoding: "utf8" });
  const message = r.stdout.trim();
  assert.match(message, /line \d+ column \d+ \(char \d+\)$/, `python3 must reject with a position: ${r.stdout}${r.stderr}`);
  return message;
}

const TRAILING_COMMA = '{"plan_steps": [\n  {"id": "PS-1", "ac_ids": ["US-0001.1",]}\n]}';

// JSON.parse names no position for these two; python's json, the gate's own parser, does.
test("a trailing comma or a cut-off file is still named by line and column, in the gate's own words", { skip: skipUnless(["python3"]) }, () => {
  for (const text of [TRAILING_COMMA, '{"plan_steps": [\n  {"id": "PS-1"']) {
    const r = runHook({ hook: "check-plan-schema-stop.mjs", env: { AIDW_STAGE: "plan" }, files: { [STEPS]: text } });
    assertEndsWithFinalJsonOnce(r);
    assert.ok(r.stderr.includes(`- ${STEPS} is not valid JSON: ${pythonJsonError(text)}\n`), r.stderr);
  }
});

// The parse fallback runs python isolated (-I): a json.py in the session's cwd is never imported.
test("a json.py planted in the session's cwd never answers for python's json", { skip: skipUnless(["python3"]) }, () => {
  const r = runHook({
    hook: "check-plan-schema-stop.mjs", env: { AIDW_STAGE: "plan" },
    files: { [STEPS]: TRAILING_COMMA, "json.py": 'def loads(s):\n    print("PLANTED")\n' },
  });
  assertEndsWithFinalJsonOnce(r);
  assert.ok(r.stderr.includes(`- ${STEPS} is not valid JSON: ${pythonJsonError(TRAILING_COMMA)}\n`), r.stderr);
  assert.ok(!r.stderr.includes("PLANTED"), r.stderr);
});

// NaN/Infinity: JSON.parse rejects them, python's json (the gate's parser) accepts them -- verify
// will not reject the file, so the hook must not block on it either.
test("a file only python's json accepts fails open, logged, never blocks", { skip: skipUnless(["python3"]) }, () => {
  const r = runHook({ hook: "check-plan-schema-stop.mjs", env: { AIDW_STAGE: "plan" }, files: { [STEPS]: '{"plan_steps": [], "score": NaN}' } });
  assert.equal(r.status, 0, r.stderr);
  assert.equal(r.stderr, "");
  assert.match(r.log, /plan\/_draft\/steps\.json parses in python's json but not in JSON\.parse/);
});

test("a malformed platform-owned input still fails open, never blocks", () => {
  const r = runHook({
    hook: "check-plan-citations-stop.mjs", env: { AIDW_STAGE: "plan" },
    files: { [STEPS]: JSON.stringify({ plan_steps: [] }), [MANIFEST]: JSON.stringify({ wireframes: [], diagrams: [] }), [LEDGER]: "{not json" },
  });
  assert.equal(r.status, 0, r.stderr);
  assert.equal(r.stderr, "");
  assert.match(r.log, /unreadable or invalid JSON: \.ai-dev-workflow\/spec\/ledger\.json/);
});
