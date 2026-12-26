// lib/renudge.mjs (ruling R3): the opt-in Stop hooks block at the first Stop as before, then at
// most once more per invocation, and only for a finding the turn has not seen. In-process, no
// python/git/bash -- runs everywhere. Every stdin comes from the step-0 captures
// (fixtures/claude-stop-stdin-*.json); TMPDIR, TMP and TEMP point at a fresh dir per test.
//
// Run: `node --test agent/sandbox-image/hooks/renudge.test.mjs`
import { test, afterEach } from "node:test";
import assert from "node:assert/strict";
import { existsSync, mkdtempSync, mkdirSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { randomUUID } from "node:crypto";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { begin, decide, STATE_DIR_NAME } from "./lib/renudge.mjs";
import { failOpens, stopInput } from "./fixtures/renudge-harness.mjs";

const HOOK = "renudge-test";
const BASE_TMP = tmpdir();
const SAVED = { TMPDIR: process.env.TMPDIR, TMP: process.env.TMP, TEMP: process.env.TEMP };
const cleanups = [];

afterEach(() => {
  for (const [k, v] of Object.entries(SAVED)) {
    if (v === undefined) delete process.env[k];
    else process.env[k] = v;
  }
  while (cleanups.length) rmSync(cleanups.pop(), { recursive: true, force: true, maxRetries: 3 });
});

/** A fresh repo root (where fail-opens are logged) and temp dir, and one session's two Stop shapes. */
function session({ sid = randomUUID(), noSession = false, tmpIsFile = false } = {}) {
  const root = mkdtempSync(join(BASE_TMP, "aidw-renudge-"));
  cleanups.push(root);
  const tmp = join(root, "tmp");
  if (tmpIsFile) writeFileSync(tmp, "not a directory");
  else mkdirSync(tmp);
  for (const k of ["TMPDIR", "TMP", "TEMP"]) process.env[k] = tmp;
  const overrides = { session_id: sid, cwd: root };
  const first = stopInput("first", overrides);
  const active = stopInput("active", overrides);
  if (noSession) {
    delete first.session_id;
    delete active.session_id;
  }
  // Each step runs begin() then decide(), as a hook does.
  const stop = (input, findings) => (begin(HOOK, input) ? decide(HOOK, input, findings) : "allow (begin)");
  return { root, tmp, first, active, stop };
}

test("first Stop blocks, a repeat allows, one new item re-nudges, the next new item hits the cap", () => {
  const s = session();
  assert.equal(s.stop(s.first, ["absence-first:US-0001.1"]), "block");
  assert.equal(s.stop(s.active, ["absence-first:US-0001.1"]), "allow");
  assert.equal(s.stop(s.active, ["absence-first:US-0001.1", "fiat:US-0002.1"]), "block");
  assert.equal(s.stop(s.active, ["absence-first:US-0001.1", "fiat:US-0002.1", "padding:US-0003.1"]), "allow");
  assert.equal(failOpens(s.root), 0, "every allow was a real allow, never a fail-open");
});

test("a gate-backed finding still present re-nudges once, inside the same cap", () => {
  const s = session();
  const gated = (input, findings) => (begin(HOOK, input) ? decide(HOOK, input, findings, { gateBacked: findings.filter((f) => f.startsWith("near-duplicate:")) }) : "allow (begin)");
  assert.equal(gated(s.first, ["near-duplicate:a", "near-duplicate:b", "catch-all-throw:c"]), "block");
  assert.equal(gated(s.active, ["catch-all-throw:c"]), "allow", "a seen finding that is not gate-backed allows, as before");
  assert.equal(gated(s.active, ["near-duplicate:a", "catch-all-throw:c"]), "block", "the kept near-duplicate uses the one re-nudge");
  assert.equal(gated(s.active, ["near-duplicate:a"]), "allow", "the cap still holds");
  assert.equal(failOpens(s.root), 0);
});

test("a strict subset (a partial fix) never re-nudges", () => {
  const s = session();
  assert.equal(s.stop(s.first, ["k:a", "k:b", "k:c"]), "block");
  assert.equal(s.stop(s.active, ["k:a"]), "allow");
  assert.equal(s.stop(s.active, []), "allow");
  assert.equal(failOpens(s.root), 0);
});

test("seen is a union: an item dropped and then back is not new", () => {
  const s = session();
  assert.equal(s.stop(s.first, ["k:a", "k:b"]), "block");
  assert.equal(s.stop(s.active, ["k:a"]), "allow");
  assert.equal(s.stop(s.active, ["k:a", "k:b"]), "allow", "b was seen at the first Stop");
  assert.equal(failOpens(s.root), 0);
});

test("the same items in a different order allow", () => {
  const s = session();
  assert.equal(s.stop(s.first, ["k:a", "k:b"]), "block");
  assert.equal(s.stop(s.active, ["k:b", "k:a", "k:a"]), "allow");
  assert.equal(failOpens(s.root), 0);
});

test("findings that differ only after the 3rd item (identical message text) block", () => {
  const s = session();
  assert.equal(s.stop(s.first, ["k:a", "k:b", "k:c", "k:d"]), "block");
  assert.equal(s.stop(s.active, ["k:a", "k:b", "k:c", "k:e"]), "block");
});

test("no session_id: today's rule -- the first Stop blocks, an active one allows, nothing logged", () => {
  const s = session({ noSession: true });
  assert.equal(s.stop(s.first, ["k:a"]), "block");
  assert.equal(begin(HOOK, s.active), false, "an active Stop with no session exits at once");
  assert.equal(decide(HOOK, s.active, ["k:a", "k:b"]), "allow");
  assert.equal(failOpens(s.root), 0);
});

for (const sid of ["../escape", "a/b", ".."]) {
  test(`a session_id like ${JSON.stringify(sid)} is treated as missing`, () => {
    const s = session({ sid });
    assert.equal(s.stop(s.first, ["k:a"]), "block");
    assert.equal(s.stop(s.active, ["k:a", "k:b"]), "allow (begin)");
    assert.equal(decide(HOOK, s.active, ["k:a", "k:b"]), "allow");
    assert.equal(failOpens(s.root), 0);
    assert.ok(!existsSync(join(s.tmp, STATE_DIR_NAME)) || readdirSync(join(s.tmp, STATE_DIR_NAME)).length === 0, "no state written");
  });
}

test("an active Stop with no state file allows and logs one fail-open", () => {
  const s = session();
  assert.equal(s.stop(s.active, ["k:a"]), "allow");
  assert.equal(failOpens(s.root), 1);
});

test("a state I/O error (TMPDIR is a file) allows and logs one fail-open", () => {
  const s = session({ tmpIsFile: true });
  assert.equal(s.stop(s.first, ["k:a"]), "block", "the first Stop keeps today's rule");
  assert.equal(failOpens(s.root), 0);
  assert.equal(s.stop(s.active, ["k:a", "k:b"]), "allow");
  assert.equal(failOpens(s.root), 1);
});
