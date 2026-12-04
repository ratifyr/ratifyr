// check-otel-signal-stop.mjs: blocks (exit 2, naming each framework and the signals the check
// accepts for it) when a declared framework has no OpenTelemetry signal in the app's own files,
// passes once it has one, re-nudges when a fix drops another framework's signal, gates on stage, and
// stays silent with no tech-stack record. The hook resolves its helper next to itself, so the
// blocking tests run the mirrored otel_signal_checks.py in this directory; they are skipped where
// bash/git/python3 aren't runnable (a Windows dev box). The helper's own logic is pinned by
// `uv run python -m src.gates.otel_signal_checks`.
//
// Run: `node --test agent/sandbox-image/hooks/check-otel-signal-stop.test.mjs`
import { test } from "node:test";
import assert from "node:assert/strict";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { FINAL_JSON_LINE } from "./lib/renudge.mjs";
import { SKIP_UNLESS_HOOK_DEPS, failOpens, harness, makeRepo, writeFiles } from "./fixtures/renudge-harness.mjs";

const HOOK_PATH = join(dirname(fileURLToPath(import.meta.url)), "check-otel-signal-stop.mjs");
const CODE_STAGE = { AIDW_STAGE: "minimal-code-to-green" };
const TECH_STACK = {
  ".ai-dev-workflow/02-tech-stack.approved.json": JSON.stringify({
    frameworks: { status: "present", reason: "", values: ["Next.js 16 (App Router)", "React 19"] },
  }),
};
const pkg = (deps) => JSON.stringify({ dependencies: { next: "16", react: "19", ...deps } });

/** Next+React declared, the server instrumented with sdk-node only. @vercel/otel appears only where
 * the check must not look: the tech-stack doc, a test, an install. */
function app() {
  return makeRepo({
    ...TECH_STACK,
    ".ai-dev-workflow/02-tech-stack.md": "## Observability\nUse @vercel/otel.",
    "apps/web/package.json": pkg({ "@opentelemetry/sdk-node": "^0.52" }),
    "apps/web/src/instrumentation.node.ts": "import { NodeSDK } from '@opentelemetry/sdk-node';",
    "apps/web/tests/otel.test.ts": "vi.mock('@vercel/otel');",
    "apps/web/node_modules/@vercel/otel/index.js": "module.exports = '@vercel/otel';",
  });
}

test("blocks naming React and its accepted signals, then allows once @vercel/otel is added", { skip: SKIP_UNLESS_HOOK_DEPS }, () => {
  const h = harness(HOOK_PATH, app(), CODE_STAGE);
  try {
    let r = h.stop("first");
    assert.equal(r.status, 2, r.stderr);
    assert.match(r.stderr, /code\.otel/);
    assert.match(r.stderr, /^- React 19: `@opentelemetry\/sdk-trace-web` or `@vercel\/otel`$/m);
    assert.ok(!/^- Next/m.test(r.stderr), r.stderr);
    assert.match(r.stderr, /at startup per the tech-stack doc's Observability section/);
    assert.ok(r.stderr.includes(FINAL_JSON_LINE), r.stderr);

    writeFiles(h.root, { "apps/web/package.json": pkg({ "@opentelemetry/sdk-node": "^0.52", "@vercel/otel": "^1" }) });
    r = h.stop("first");
    assert.equal(r.status, 0, r.stderr);
    assert.equal(failOpens(h.root), 0, "a real answer is never a fail-open");
  } finally {
    h.cleanup();
  }
});

test("re-nudge: a fix that drops Next's signal blocks once more, naming Next", { skip: SKIP_UNLESS_HOOK_DEPS }, () => {
  const h = harness(HOOK_PATH, app(), CODE_STAGE);
  try {
    assert.equal(h.stop("first").status, 2);
    assert.equal(h.stop("active").status, 0, "the same finding never re-nudges");

    // React fixed, but the sdk-node signal (Next's) is gone with it: a new finding.
    writeFiles(h.root, {
      "apps/web/package.json": pkg({ "@opentelemetry/sdk-trace-web": "^1" }),
      "apps/web/src/instrumentation.node.ts": "export {};",
    });
    const r = h.stop("active");
    assert.equal(r.status, 2, r.stderr);
    assert.match(r.stderr, /^- Next\.js 16 \(App Router\): `@vercel\/otel` or `@opentelemetry\/sdk-node`$/m);
    assert.ok(!/^- React/m.test(r.stderr), r.stderr);
    assert.ok(r.stderr.includes(FINAL_JSON_LINE), r.stderr);
    assert.deepEqual(h.state(), { seen: ["otel:Next.js 16 (App Router)", "otel:React 19"], renudges: 1 });
    assert.equal(failOpens(h.root), 0);
  } finally {
    h.cleanup();
  }
});

test("no signal in any file: every declared framework is named (grep finds nothing, the app still has files)", { skip: SKIP_UNLESS_HOOK_DEPS }, () => {
  const h = harness(HOOK_PATH, makeRepo({ ...TECH_STACK, "apps/web/package.json": pkg({}), "apps/web/src/app/page.tsx": "export default 1;" }), CODE_STAGE);
  try {
    const r = h.stop("first");
    assert.equal(r.status, 2, r.stderr);
    assert.match(r.stderr, /^- Next\.js 16 \(App Router\): /m);
    assert.match(r.stderr, /^- React 19: /m);
    assert.equal(failOpens(h.root), 0);
  } finally {
    h.cleanup();
  }
});

test("no application file at all: allows, like the gate on nothing to read", { skip: SKIP_UNLESS_HOOK_DEPS }, () => {
  const h = harness(HOOK_PATH, makeRepo({ ...TECH_STACK, "README.md": "# app" }), CODE_STAGE);
  try {
    const r = h.stop("first");
    assert.equal(r.status, 0, r.stderr);
    assert.equal(failOpens(h.root), 0);
  } finally {
    h.cleanup();
  }
});

test("a *.csproj counts wherever it is, as at the gate; a venv/ install never does", { skip: SKIP_UNLESS_HOOK_DEPS }, () => {
  const stack = (fw) => ({
    ".ai-dev-workflow/02-tech-stack.approved.json": JSON.stringify({ frameworks: { status: "present", reason: "", values: [fw] } }),
  });
  // The signal only in a project file under a build-output-named folder: the gate reads it, so it passes.
  let h = harness(HOOK_PATH, makeRepo({
    ...stack("ASP.NET Core"),
    "src/Api/Program.cs": "var app = WebApplication.Create();",
    "build/Api/Api.csproj": '<PackageReference Include="OpenTelemetry.Extensions.Hosting" />',
  }), CODE_STAGE);
  try {
    const r = h.stop("first");
    assert.equal(r.status, 0, r.stderr);
    assert.equal(failOpens(h.root), 0);
  } finally {
    h.cleanup();
  }
  // The signal only inside an installed package: not the app's own.
  h = harness(HOOK_PATH, makeRepo({
    ...stack("FastAPI"),
    "app/main.py": "from fastapi import FastAPI\napp = FastAPI()",
    "venv/lib/python3.12/site-packages/opentelemetry/sdk/__init__.py": "import opentelemetry.sdk",
  }), CODE_STAGE);
  try {
    const r = h.stop("first");
    assert.equal(r.status, 2, r.stderr);
    assert.match(r.stderr, /^- FastAPI: /m);
  } finally {
    h.cleanup();
  }
});

test("exits 0 silently on another stage, and with no tech-stack record", () => {
  const cases = [
    { env: { AIDW_STAGE: "ac-to-tests" }, files: TECH_STACK },
    { env: CODE_STAGE, files: {} },
  ];
  for (const { env, files } of cases) {
    const h = harness(HOOK_PATH, makeRepo({ ...files, "apps/web/package.json": pkg({}) }), env);
    try {
      const r = h.stop("first");
      assert.equal(r.status, 0, `${JSON.stringify(env)}: ${r.stderr}`);
      assert.equal(r.stderr, "", JSON.stringify(env));
      assert.equal(failOpens(h.root), 0, `nothing ran, so nothing failed open: ${JSON.stringify(env)}`);
    } finally {
      h.cleanup();
    }
  }
});

test("fails open, never blocks, when git and python can't be run", () => {
  const emptyPath = mkdtempSync(join(tmpdir(), "aidw-no-tools-"));
  const h = harness(HOOK_PATH, makeRepo({ ...TECH_STACK, "apps/web/package.json": pkg({}) }), {
    ...CODE_STAGE, PATH: emptyPath, Path: emptyPath,
  });
  try {
    const r = h.stop("first");
    assert.equal(r.signal, null, r.stderr);
    assert.equal(r.status, 0, r.stderr);
    assert.equal(failOpens(h.root), 1, "the failed call must be recorded via reportFailOpen");
  } finally {
    h.cleanup();
    rmSync(emptyPath, { recursive: true, force: true, maxRetries: 3 });
  }
});
