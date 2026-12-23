# The health score and the Metrics Report

How ratifyr scores a repository and decides whether a run is merge-ready. The scan scope and the
tool settings that keep a score stable are at the end.

## The health score

One number, 0–100, computed in one function (`health_score()`, version 3, in codescan's [health.py](https://github.com/ratifyr/images/blob/main/codescan/src/codescan/health.py): the agent imports the `ratifyr-codescan` package, so codescan's own score is this one) as a **weighted blend of nine subscores × a security-tool-coverage multiplier**. Each subscore is 0–100 and `null` when its input was not measured. Security carries the most weight by design — this is an enterprise pipeline and a leaked secret matters more than a duplicated helper.

Version 3 changes (research-note lessons): the security leg is **density-aware** (a fixed finding count scores higher in a larger codebase, sub-linearly, so size relieves but can never mask risk); scored tallies count **application findings only** (`agent-work/` scratch, `node_modules/`, build output are reported but never scored); and a **failed security tool now costs score** instead of inflating it — `score = round(raw × multiplier)` where `multiplier = sqrt(fraction of applicable security tools that completed)` when below `HEALTH_MIN_SECURITY_COVERAGE` (default 1.0). Both `health_raw` and the adjusted `health_score` are reported, along with `health_basis` (a one-line derivation per leg), `active_critical_count` (display only — **never** caps the score) and `kloc`. Tools whose applicability probe found nothing to scan (`not_applicable` — bandit on a .NET repo) are excluded from both `degraded` and the coverage denominator.

| Subscore | Weight | Derivation (clamped to 0–100) |
|---|---|---|
| Security | 0.40 | `100·exp(−(risk/size_factor)/25)` with risk units `critical 20 / high 8 / medium 2.5 / low 0.5 / info 0.1` over **application security findings only** (vulnerabilities, secrets, SAST, misconfig, licence) and `size_factor = sqrt(max(kloc, 10)/10)` — kloc from scc's non-blank non-comment code lines, data/markup languages excluded. The floor equals the reference: density relieves above 10 kloc, never amplifies below it. Worked example: 7 highs on 50.9 kloc → 37, on 2 kloc → 73 (v2 scored both 0/85). `null` — not 100 — when fewer than half the applicable security scanners completed: two of five tools is not a measurement. |
| Coverage | 0.12 | `0.75·line + 0.25·branch` — the raw percentages, not distance-to-the-95%-gate (the gate is enforced separately; a leg that saturates at 100 on every passing run measures nothing). |
| Dependencies | 0.12 | `100 − min(100, 5·outdated_packages)` from the `outdated` scanner leg (`npm outdated` / `dotnet list package --outdated` / `pip list --outdated` — the pipeline's one deliberately networked probe, fail-open). Staleness only: dependency CVEs and licence findings already score in Security, and counting them twice would double-charge. |
| AC verification | 0.10 | `100 · (solidly-verified ACs + 0.5·flaky ACs) / total ACs` from the Eval layer. |
| Accessibility | 0.07 | Lighthouse accessibility, worst measured route, used as-is. `null` until e2e has run. |
| Complexity | 0.06 | `0.7·(100 − 10·max(0, mean_ccn − 5)) + 0.3·(100 − 2·max(0, max_ccn − 15))` — the max-CCN term stops one monster function hiding behind a good mean. Measured over application files only (vendored/build paths are filtered). |
| Performance | 0.05 | Lighthouse performance, worst measured route. Lowest weight because it is timing-noisy. |
| Duplication | 0.04 | `100 − 3·duplication_percent`. |
| Maintainability | 0.04 | `100 − 3·(maintainability findings)` — excluding complexity and docstring findings, which already score elsewhere — averaged with Python docstring coverage when measured. |

**Unmeasured subscores redistribute.** A `null` leg's weight is spread proportionally over the measured ones, so a pre-e2e scan is still a 0–100 score — and `health_weights_used` on the summary records what the score *actually* weighed. Comparing this score with the baseline's (`_health_comparable` in [agent/src/metrics_nodes.py](../agent/src/metrics_nodes.py), stamped as `health_score_comparable` for the Quality tab's baseline note) requires equal `health_weights_used` **and** `health_score_version` **and** `health_coverage_fraction` — without the last, a scanner flake between baseline and latest would read as a score regression. Scores that differ on any of the three are different formulas, not a regression. Exit criterion 5 does not use this score: it compares this lap's Code Health with the platform's baseline snapshot, scored by the same function on both sides.

Weights are env-overridable (`HEALTH_WEIGHT_SECURITY`, `HEALTH_WEIGHT_COVERAGE`, `HEALTH_WEIGHT_DEPENDENCIES`, `HEALTH_WEIGHT_AC_VERIFICATION`, `HEALTH_WEIGHT_ACCESSIBILITY`, `HEALTH_WEIGHT_COMPLEXITY`, `HEALTH_WEIGHT_PERFORMANCE`, `HEALTH_WEIGHT_DUPLICATION`, `HEALTH_WEIGHT_MAINTAINABILITY`); the defaults above and every curve constant are asserted in `repo_scan`'s self-check so this table cannot silently drift. The `outdated` leg is excluded from the report's `content_hash` (an upstream registry publishing a release must not change the hash of an unchanged worktree) and runs only in the final metrics scan, never in the per-commit background refresh. Note: the v3 upgrade itself changes `content_hash` once for every repo (findings gained `tools`/`actionable` keys) — the first post-upgrade delta is a format change, not "the repo changed".

Since the Metrics Report (next section) this 9-part score is internal: the Quality tab shows its per-subscore breakdown with the weights used, and it feeds the scan delta. The metrics bar's three rings and every floor use the report's category scores instead (before a run's first report gate, the bar shows only a Code Health preview the background scan scores with the same function, labelled as one).

*Version 2, for the archaeology:* security = `100 − (40·crit + 15·high + 5·med + 1·low)` over absolute counts — size-blind (7 highs scored 0 on any repo), it counted the pipeline's own `agent-work/` scratch, and a failed security tool made the leg `null`, redistributing its 0.40 weight onto the other legs — *inflating* the score exactly when measurement was weakest. *Version 1:* `100 − (25·crit + 10·high + 3·med + 0.5·low over all findings) − 2·(dup% over 3) − 3·(mean_ccn over 5)` — it ignored coverage, dependencies, AC verification and Lighthouse entirely, and counted quality findings at security prices.

## The Metrics Report

One report per run and one renderer. `agent/src/metrics_report.py` `build_report` turns code-gathered inputs into a fixed-shape JSON model (every list capped, then "+N more"); `render_html` renders it through one autoescaped Jinja2 template (`agent/src/report_templates/metrics_report.html.j2`, GitHub-safe tags only), which includes codescan's `category.html.j2` for each category: the Code Health section reads exactly like codescan's own report. That HTML is the PR body, `EXIT-REPORT.md`, `09-metrics-exit.md` and `history/<run_id>-exit.md`. The authoritative JSON is the `dbo.metrics_reports` row written at finalize; the Report tab shows `standalone_html` of that row in a sandboxed iframe (codescan's branded page: the Bancroftway lockup, ratifyr's wordmark and the DESIGN.md section 21 footer). The model writes only four capped slots (PR title, change summary, needs setup, risk notes); the verdict, blockers, scores and criteria are code.

| Category | Scored rows | Context (unscored) | Floor |
|---|---|---|---|
| Code Health (both scopes) | Security (density-normalised), Complexity, Duplication, Maintainability: the `HEALTH_WEIGHT_*` weights renormalised over these four, times the security-tool-coverage multiplier | — | `AIDW_CODE_HEALTH_FLOOR` (80), absolute, brownfield included |
| App Health (full scope) | Test coverage (0.75 line + 0.25 branch), test pass rate (quarantined flaky tests excluded), route security, accessibility, DAST (the ZAP scan; route security, accessibility, DAST and performance are measured by ratifyr/images' appscan container on the running app): `AIDW_APP_HEALTH_*_WEIGHT` | Lighthouse performance | `AIDW_APP_HEALTH_FLOOR` (80); the category is n/a when the app cannot start |
| Framework Effectiveness (full scope) | Delivery (this run's own live criteria whose tests pass in this lap), first-pass rate: `AIDW_FRAMEWORK_*_WEIGHT` | cost, wall time, estimated hours saved | none (criterion 9 gates delivery) |

A not-applicable row's weight is redistributed over the applicable rows. A required row that could not be measured makes its whole category "not measured", which blocks the floor: breaking a measurement can never raise a gated score.

Code Health scans a clean extraction of one committed SHA's tracked files (`git ls-tree` + `git cat-file`, so `export-ignore` cannot hide code; no installs, no untracked files) with the `code_health` profile, and the section is cached in `dbo.code_health_cache` per (sha, toolchain digest, settings digest). The repository page's "Generate Code Health Report" is the same report's Code Health scope (`agent/src/health_report.py`), so for a commit a run already measured it renders byte-identically. That job's sandbox carries no model credential and pins the org settings.

**Final report gate.** `report_gate` evaluates the exit criteria 0-14 (`agent/src/exit_criteria.py`; 16 results with 6a and 6b, each met, not met, not measured or not applicable) from checkpointed state and this lap's measurement only. Merge-ready means every criterion is met or not applicable. Criterion 5 compares against a baseline snapshot the platform measures before any code-writing stage (never the agent-writable baseline file); the snapshot carries to every new run until a run is merge-ready (a snapshot whose Code Health scan failed is measured again at its own commit by the next capture, and a baseline with nothing to score makes criterion 5 not applicable), and its coverage comes only from a platform measurement on a code-identical commit. Failing fixable items go to `report_fix` (`prompts/report_fix.md`) and back through `r_report`, e2e and `metrics_compute`: at most `AIDW_REPORT_GATE_MAX_FIX_LAPS` laps within `AIDW_REPORT_GATE_MAX_MINUTES`, only while the failing set changes, and never in YOLO, where a not-merge-ready PR opens as a draft. Failing criteria set no `run_failure`: the session ends `failed` with `merge_ready = false`, so targeted fix stays available. Headless runs exit 4 when finished but not merge-ready, and 3 when held for a person: a sign-in decision the run may not make itself (`report_gate_nodes.headless_exit_code`, the one owner of these codes).

## Scan scope and stable scores

**Scan policy.** A repository admin can declare rule scopes that the Code Health scan does not
count, because a rule class misfires on what the repository is: a tooling repository whose job is
to run subprocesses, or a scripts folder that reads files by name. Each scope names a tool, a rule
id or prefix, optional paths and a reason (`agent/src/repo_scan_policy.py`, table
`dbo.repo_scan_policy`). The platform ignores repository-level tool configs such as `.bandit`,
ESLint overrides or `.gitleaks.toml` on purpose, because a config file in the tree is invisible to
the person reading the score. The policy is the one visible way to scope a scan:

- Every Metrics Report and the Quality tab list each scope with the number of findings it removed.
- A scope is refused for a secret-scanning tool, an unknown tool or an empty reason.
- At apply time a scope never removes a `secret`-category or `critical` finding, whatever it says.

**sonarjs maintainability rules.** `eslint-plugin-sonarjs` code-smell rules (cognitive complexity,
nested conditionals, duplicated branches, unused imports and the like) grade as `maintainability`,
not `sast`, so a nested ternary does not weigh on the security subscore. The list is explicit
(`repo_scan.SONARJS_MAINTAINABILITY_RULES`). A sonarjs rule missing from it stays `sast`, so the
list errs towards security.

**semgrep timeout.** semgrep runs with `--timeout <AIDW_SEMGREP_RULE_TIMEOUT_SECONDS>` (default 30
seconds per rule and file) and `--timeout-threshold 0`. semgrep's own default of 5 seconds silently
dropped matches on a busy host, so the same commit scored differently from run to run.

**Cache key.** The Code Health section is cached per commit, toolchain digest and settings digest.
A change to how the section is computed bumps `code_health.SECTION_VERSION`, which invalidates
every cached section.
