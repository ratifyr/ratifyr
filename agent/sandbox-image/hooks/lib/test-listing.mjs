// The per-AC test listing (ruling R4) for check-test-quality-stop.mjs and check-coverage-stop.mjs --
// the same union the gates read (ac_coverage_gate.per_ac_test_listing): the first 60 test files,
// which the file-level checks read (helper files and files naming no AC included), then every listed
// text file (`grep -I`) that mentions an AC id, uncapped, so a criterion's count never stops at the
// 60th file.
//
// TEST_FILE_LISTING is ported VERBATIM from ac_residue_checks.py's `_TEST_FILE_LISTING` (same
// git-ls-files-plus-grep pipeline, same excluded directories, same binary-extension denylist). Keep
// it in sync by hand: no automated drift guard spans a Python string and a JS file. `ls-files -co`,
// not `git grep`: every test a turn writes is still untracked when the hook reads it.
import { execSync } from "node:child_process";

export const TEST_FILE_LISTING =
  "git ls-files -co --exclude-standard | grep -iE '(test|spec)' " +
  "| grep -viE '(^|/)(node_modules|\\.playwright-browsers|bin|obj|dist|build|\\.next|\\.venv|vendor|test-?results|coverage|\\.ai-dev-workflow|agent-work)/' " +
  "| grep -viE '\\.(png|jpe?g|gif|webp|ico|pdf|zip|gz|tar|mp4|webm|woff2?|ttf|eot|dll|exe|so|dylib|pyc|class|jar)$'";

// A copy of test_quality_checks.py's AC_MENTION_ERE; test-listing.test.mjs holds the two equal.
export const AC_MENTION_ERE = "(US|AC)[^A-Za-z0-9]{0,2}[0-9]{4}";

// The file-level lint checks' cap (ruling C7, ac_coverage_gate.LINT_LISTING_CAP): the union's first
// LINT_LISTING_CAP paths are the listing's first 60, all those checks read.
export const LINT_LISTING_CAP = 60;

// Paths only, never contents, but now uncapped: past execSync's 1 MiB default on a huge repo it
// would throw and the hook would fail open (see check-ac-residue-stop.mjs's identical margin).
const MAX_BUFFER_BYTES = 32 * 1024 * 1024;

// The listing's own limit, so a slow grep over a huge repo fails open (the caller's reportFailOpen)
// inside check-test-quality-stop's 30 s Stop budget, which also holds its 17 s python helper. A
// hook constant, not a setting.
const LISTING_TIMEOUT_MS = 8000;

/** The union's paths under `cwd`, de-duplicated in order. Throws when bash can't run or the listing
 * outlasts LISTING_TIMEOUT_MS. stderr is ignored, so a pipeline stage left running past a timeout
 * holds no pipe of the hook's own. */
export function listPerAcTestFiles(cwd) {
  const out = execSync(
    `{ ${TEST_FILE_LISTING} | head -${LINT_LISTING_CAP}; ` +
      `${TEST_FILE_LISTING} | xargs -r -d '\\n' grep -l -I -i -E '${AC_MENTION_ERE}' -- 2>/dev/null; } || true`,
    {
      cwd, encoding: "utf8", shell: "/bin/bash", maxBuffer: MAX_BUFFER_BYTES,
      timeout: LISTING_TIMEOUT_MS, stdio: ["ignore", "pipe", "ignore"],
    },
  );
  return [...new Set(out.split("\n").map((l) => l.trim()).filter(Boolean))];
}
