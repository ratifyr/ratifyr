#!/usr/bin/env node
// Stop hook: the code stage's same-turn copy of test_coverage_gate's `code.otel` -- every framework
// the approved tech stack declares must show an OpenTelemetry signal the check accepts for it before
// the minimal-code-to-green turn ends. Live (run ecb28cdf): the draft instrumented the Next.js server
// with @opentelemetry/sdk-node only, the declared React frontend had no accepted signal, and verify's
// rejection cost a whole draft (INFRA RETRY 1/2). The prompt already said all of this.
//
// WHY A PYTHON SUBPROCESS, NOT A JS PORT: gates/otel_signal_checks.py holds the ONE needle table and
// decision (byte-identical staged copy beside this hook in /opt/aidw-hooks/). This hook only
// gathers data: the declared frameworks and the application's own files.
//
// Its file set is BROADER than the gate's sample (every non-test application source file and
// package.json, minus build output, installs and .ai-dev-workflow/, plus every *.csproj wherever it
// is, as the gate reads them), so it can only be less strict than the gate, never stricter. Unlike
// the gate it does not skip OTel when the declared backend isn't hosted -- that turn's verify fails
// on hosting anyway. FAILS OPEN on anything ambiguous; no readable tech-stack frameworks is a silent
// allow, as in the gate.
//
// Two known ways it is stricter than the gate. (1) The gate reads frameworks through the full
// TechStack schema: a record that fails that validation reads as "no frameworks" and the gate skips
// code.otel, while this hook still reads the raw `frameworks.values` and can block. (2) It also
// leaves out venv/ (a virtualenv the gate counts as application files only because its own list
// lacks the name): a signal found only inside an installed package is not the app's own.
//
// GREP FIRST, so the reading stays bounded on a large repo: the helper names the accepted signals,
// `git grep -l -i -F` finds the files holding any of them, and only those are read and handed back.
// A file no signal matched cannot change the answer; one of them, sent empty, stands for "the app
// has files" (the helper fails open on none). Each call is capped (CALL_TIMEOUT_MS, GIT_TIMEOUT_MS):
// two of each stay inside the Stop entry's 30 s.
//
// OPT-IN RE-NUDGE (R3, lib/renudge.mjs): an active Stop re-runs the check and blocks once more only
// on a finding this turn has not seen. Finding key: `otel:<framework>`.
import { readFileSync, existsSync } from "node:fs";
import { spawnSync } from "node:child_process";
import { pyHelper } from "./lib/py-helper.mjs";
import { reportFailOpen } from "./lib/report-fail-open.mjs";
import { repoRoot } from "./lib/repo-root.mjs";
import { decide, FINAL_JSON_LINE } from "./lib/renudge.mjs";
import { readRepoFiles, renudgeInput } from "./lib/stop-hook.mjs";

const HOOK_NAME = "check-otel-signal-stop";
const stage = process.env.AIDW_STAGE || "unknown";

if (stage !== "minimal-code-to-green") process.exit(0);

// Approved first, the draft when it declares none -- test_coverage_gate._declared_frameworks.
const TECH_STACK_PATHS = [".ai-dev-workflow/02-tech-stack.approved.json", ".ai-dev-workflow/02-tech-stack.draft.json"];
// Next to this hook: /opt/aidw-hooks/ in the image, the mirrored copy in a checkout (node tests).
const HELPER = pyHelper("otel_signal_checks.py", import.meta.url);
const CALL_TIMEOUT_MS = 7_000;
const GIT_TIMEOUT_MS = 6_000;
const MAX_BUFFER = 256 * 1024 * 1024;
// repo_scan._NON_APPLICATION_DIR_NAMES at any depth (build output, installs, pipeline scratch), plus
// venv/ -- the same kind of install as .venv/.
const NON_APP_RE = /(^|\/)(agent-work|\.ai-dev-workflow|node_modules|\.playwright-browsers|bin|obj|dist|build|out|\.next|\.nuxt|\.angular|\.venv|venv|vendor|TestResults|coverage)\//;
// A subset of write_scope_checks._is_test_path, so the hook never drops a file the gate reads. Any
// one of these marks a test path.
const TEST_RES = [
  /(^|\/)(tests|__tests__|test|e2e)\//,
  /\.(test|spec)\.tsx?$/,
  /(^|\/)[\w.]+\.Tests\//,
  /(^|\/)test_\w+\.py$/,
];
const isTestPath = (path) => TEST_RES.some((re) => re.test(path));
// write_scope_checks._SOURCE_EXTENSIONS (matched case-insensitively, as the extension after the last dot).
const SOURCE_EXTENSIONS = new Set([
  "ts", "tsx", "js", "jsx", "mjs", "cjs", "vue", "svelte", "cs", "fs", "vb", "py", "go", "rb", "java", "kt",
  "rs", "php", "html", "css", "scss", "razor", "cshtml", "dart", "swift",
]);
function isSourcePath(path) {
  const dot = path.lastIndexOf(".");
  return dot >= 0 && SOURCE_EXTENSIONS.has(path.slice(dot + 1).toLowerCase());
}

/** The files the check reads: every *.csproj, wherever it is (the gate lists them unfiltered, test
 * projects' included); every package.json and non-test source file outside build output/installs. */
function isAppFile(path) {
  if (path.endsWith(".csproj")) return true;
  if (NON_APP_RE.test(path)) return false;
  return /(^|\/)package\.json$/.test(path) || (isSourcePath(path) && !isTestPath(path));
}

const input = renudgeInput(HOOK_NAME, stage);
const cwd = repoRoot(input);

function declaredFrameworks() {
  for (const rel of TECH_STACK_PATHS) {
    const path = `${cwd}/${rel}`;
    if (!existsSync(path)) continue;
    let techStack;
    try {
      techStack = JSON.parse(readFileSync(path, "utf8"));
    } catch {
      continue; // the gate skips an unparsable record silently too
    }
    const raw = techStack?.frameworks;
    const values = [raw, raw?.values].find(Array.isArray) ?? [];
    if (values.length > 0) return values.map(String);
  }
  return [];
}

const frameworks = declaredFrameworks();
if (frameworks.length === 0) process.exit(0); // nothing declared or readable -- the gate skips too

/** The helper's answer for `payload`, or a logged fail-open exit. */
function check(payload) {
  try {
    const proc = spawnSync("python3", [HELPER, "--check-hook"], {
      input: JSON.stringify(payload),
      encoding: "utf8",
      timeout: CALL_TIMEOUT_MS,
      maxBuffer: MAX_BUFFER,
    });
    const out = proc.status === 0 && proc.stdout ? JSON.parse(proc.stdout) : null;
    if (Array.isArray(out?.missing)) return out;
  } catch {
    // reported below
  }
  reportFailOpen(HOOK_NAME, stage, "otel_signal_checks.py subprocess failed, timed out, or produced no usable output", cwd);
  process.exit(0);
}

/** `git <args>` from the repo root, or a logged fail-open exit on any status outside `ok`. */
function git(args, ok, what) {
  const proc = spawnSync("git", args, { cwd, encoding: "utf8", timeout: GIT_TIMEOUT_MS, maxBuffer: MAX_BUFFER });
  if (ok.includes(proc.status)) return proc.stdout.split("\0").filter(Boolean);
  reportFailOpen(HOOK_NAME, stage, `git ${what} failed or timed out (not a repo?)`, cwd);
  process.exit(0);
}

// The signals the check accepts for these frameworks, before any file is read.
const signals = check({ frameworks }).signals || {};
const needles = [...new Set(Object.values(signals).flat())];
if (needles.length === 0) process.exit(0); // no declared framework is one the check has a row for

const appFiles = git(["ls-files", "-z", "--cached", "--others", "--exclude-standard"], [0], "ls-files").filter(isAppFile);
// Tracked and untracked-not-ignored files, as listed above; exit 1 is "no match".
const hits = new Set(git(["grep", "-l", "-z", "-i", "-F", "--untracked", ...needles.flatMap((n) => ["-e", n])], [0, 1], "grep"));
// One deleted but still in the index, or raced by an in-flight write, has nothing to read: left out.
const texts = readRepoFiles(cwd, appFiles.filter((path) => hits.has(path)));
if (Object.keys(texts).length === 0) {
  const present = appFiles.find((path) => existsSync(`${cwd}/${path}`));
  if (present) texts[present] = ""; // the app has files, and none holds a signal
}

const result = check({ frameworks, texts });
const missing = result.missing;
if (decide(HOOK_NAME, input, missing.map((f) => `otel:${f}`)) === "allow") process.exit(0);

process.stderr.write(
  "The approved Tech Stack declares frameworks with no OpenTelemetry signal anywhere in the application's " +
    "own project, entry or source files -- the deterministic gate (code.otel) will reject this. Each " +
    "framework needs its own signal, even one running inside another (a Next.js app that also lists React " +
    "needs both). Add one of the signals the check accepts for each, at startup per the tech-stack doc's " +
    "Observability section, now, in this same turn:\n" +
    missing.map((f) => `- ${f}: ${(result.signals?.[f] || []).map((s) => "`" + s + "`").join(" or ")}`).join("\n") +
    `\n${FINAL_JSON_LINE}\n`,
);
process.exit(2);
