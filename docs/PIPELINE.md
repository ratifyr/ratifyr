# The pipeline

How a ticket moves through ratifyr: the graph, the files it writes into your repository, the
stage template every stage shares, and the skills each stage must use. The stage keys, in order:
tech-stack, brownfield-spec, brownfield-plan, raw-requirements, requirements-prd, specification,
plan, ac-to-tests, minimal-code-to-green, remediation, adversarial-compliance, metrics-exit.
The deterministic checks behind every stage are listed in [ARCHITECTURE.md](ARCHITECTURE.md).

## The whole graph

The diagram draws the eight steps a ticket passes through. Brownfield onboarding (brownfield-spec, brownfield-plan) runs before stage 2 on a repository with an existing app, and the requirements stages (raw-requirements, requirements-prd) are drawn inside stage 2. Human pauses at tech-stack, specification and plan. Every stage from specification onward carries a deterministic verify (spec ledger, plan diagrams, AC coverage, coverage-contract replay, remediation re-scan, adversarial claim-check, exit readiness) — never LLM self-attestation.

```mermaid
flowchart TD
    session["SESSION PROVISIONING<br/>Sandbox + repo clone + toolchain bootstrap"]
    intake["INTAKE<br/>Normalize run; hydrate prior stage state"]
    scaffold["SCAFFOLD & APP DISCOVERY<br/>Baseline capture + app suitability check + greenfield stack picker"]
    scaffold_fin["SCAFFOLD FINALIZE<br/>Write AGENTS.md, tech-stack conventions, effective DESIGN.md (repo override, else org default — overwritten every run)"]
    
    stage1["STAGE 1: TECH STACK<br/>Detect languages, frameworks, build/test commands<br/>Agent: tech-stack-draft (read-only discovery)<br/>On approval, brownfield only: bounded real boot attempt per discovered app candidate (reuses e2e's own boot/readiness/kill mechanism, sourcing the same repo config values e2e's real boot does -- a candidate that needs one just to bind its port is not miscounted as unstartable) -- persists startable/not_startable_reason/boot_evidence onto 02-tech-stack.approved.json; a non-startable app skips e2e entirely (by design -- no e2e-fix repair attempt) and blanks App Health downstream (Code Health + Framework Effectiveness unaffected); re-checkable on demand from the Tech Stack tab without a full reset"]
    
    stage2["STAGE 2: SPECIFICATION<br/>Requirements-delta: the Requirements tab only ever asks for THIS session's delta (add/change/remove), never the whole product; the requirements-prd stage (file-based, no human gate, blocking verify in every mode) merges each round's raw text into 01-requirements-prd.md, a single maintained PRD in a standard structure (Overview, Goals, Users, Functional/Non-Functional Requirements, Out of Scope, Open Questions, Revision History), viewable/downloadable from the tab. The model edits a scratch copy in place and declares every prior requirement line it removed or rewrote -- explicit, or implied by a new requirement that contradicts it -- and verify (requirements_prd.evaluate_round) diffs the edit against the round's base to prove nothing changed undeclared; the pipeline renders Revision History itself, one entry per round with the declared changes called out. Brownfield's reverse-engineered baseline seeds the same PRD once, so brownfield and greenfield converge on the same contract from ticket 2 onward.<br/>File-based: draft/audit edit spec/draft-specification.json directly with real file tools (view, targeted edits) — the file holds ONLY this ticket's delta (new stories/criteria, or ones cited via existing_us_id/existing_ac_id to revise, or named in retired_us_ids/retired_ac_ids to remove); draft response is metadata only (summary), the audit's adds story_changes (audit_findings is reserved for defects still OPEN when the pass ends -- a gap the audit found and fixed is reported via story_changes only, never audit_findings)<br/>Same-turn Stop hooks (sandbox-image/hooks/): before either draft/audit turn ends, the narrative template and (for plan) manifest.json/steps.json's schema shape, referenced wireframe/diagram files, and wireframe self-containment are all re-checked against the same rules verify enforces (no wireframe count cap), and the model is told to fix them in-turn instead of costing a whole redraft lap to discover<br/>Draft user stories + acceptance criteria (delta ticket: cite existing_us_id/existing_ac_id, retire removed features; deferred=true parks a story/criterion without retiring it; bug_affected_ac_ids reopens a pure-implementation bug fix with no wording change)<br/>Agents: specification-draft → specification-audit (both also see the last-approved specification, so a delta-sized draft doesn't lose visibility into what already exists)<br/>Verify: reads the file back, rejects it only when EVERYTHING is empty (no new/touched stories, no retirements, no bug-affected ids); spec ledger id sync — stable US-####.# ids, fail-closed citations; the full live specification (SPECIFICATION_APPROVED_PATH) is then assembled deterministically from the ledger's own status/text bookkeeping (spec_ledger.render_live_user_stories), never from trusting the model to have re-emitted everything — change badges (new/modified/deferred/activated/reopened) diffed against the last APPROVED spec, never the ledger's own rolling pre-sync state<br/>Review-depth safety net: audit's session transcript must prove it read the ENTIRE (delta-sized) file this lap (last_reviewed_run_id stamped ledger-wide) or verify rejects outright; the transcript is looked up by the per-lap audit session key (audit-{run_id}-{lap}), and a missing session/transcript under a provider that can prove reads is an infra_error verdict (infra retry budget), never a content rejection<br/>Retired scope: test files naming a retired id are deterministically gated/removed (unchanged); application code cleanup for a retired feature is a best-effort prompt nudge (fires for ANY ticket with retirements, not just tech-stack-classified brownfield repos) plus a 'review & remove if unused' list in the exit report, since production-code deletion is never forced<br/>Zero-net-delta gate: every story/AC unchanged-or-reopened vs. the last approval, nothing newly retired, and no bug_affected_ac_ids -&gt; the run ends automatically here, BEFORE the human gate (status=rejected, distinct from a real failure)<br/>Gate: human approval + sign to APPROVALS.md; approval applies tracking resets for genuinely reworded OR bug-reopened ACs (and their resolved-at provenance). No reject box — Requirements is the sole source of truth; submitting there resolves this gate with the correction (a delta, not the whole document)"]
    
    stage3["STAGE 3: PLAN<br/>File-based: draft/audit edit plan/_draft/{steps.json, manifest.json, wireframes/*.html, diagrams/*.mmd} directly with real file tools — never retype the whole plan from memory each redraft; response is metadata only (step_changes/overview/risk_notes + reviewed diagrams/wireframes; audit_findings is reserved for defects still OPEN when the pass ends, same discipline as Specification); a write-scope guard confines writes to this scratch dir<br/>Ordered implementation steps + diagrams + wireframes, explicit-only retirement (retired_step_ids / retired_wireframe_screens / retired_diagram_names — silence never retires an item)<br/>Agents: plan-draft → plan-audit<br/>Verify: reads steps.json/manifest.json back, syncs the plan_step ledger (missing-live completeness sweep, same review-depth transcript check as Specification), checks disk-vs-manifest consistency, rejects a wireframe/user_flow-diagram whose every cited criterion is retired unless it's named retired too; step↔AC linkage BOTH directions (every step cites live ac_ids or kind=infrastructure — a step may cite ONLY live ids, never a retired/deferred one alongside a live one;<br/>every eligible (new/modified/promoted) AC cited; retired-only steps dropped; a criterion DELIVERED by an earlier run and retired this round must be named in some step's removes_ids, never demanded if it was never built; every criterion the Specification marks ui_related must be cited in some wireframe's ac_ids; every plan step marked ui_related must be cited in some wireframe's ac_ids too (2026-09-24); every wireframe must itself cite at least one ac_id, or the e2e stage has nothing to match it against; no cap on wireframe count) + Mermaid/wireframe validation<br/>Diagram/wireframe staleness gate: every er/architecture diagram must be explicitly reviewed (revised, mechanically diff-verified, or confirmed current) whenever the spec changed this ticket; every wireframe/user_flow diagram whose own cited criteria changed must be reviewed too<br/>Gate: human approval + sign to APPROVALS.md; approval records plan_step_ids on the ledger. No reject box either — submitting revised Requirements here restarts the cascade at requirements-prd (GraphState.restart_from_requirements), never redrafts Plan alone against a stale spec"]
    
    stage4["STAGE 4: AC-TO-TESTS<br/>Write failing tests (TDD red) for ELIGIBLE (undelivered) ACs only; delete tests naming retired ACs; a data-touching AC grounds its assertions in the ER diagram when one exists; an AC named in bug_affected_ac_ids gets a RED test that reproduces the REPORTED failure, not just a generic assertion<br/>Same-turn Stop hooks (sandbox-image/hooks/): check-test-quality-stop.mjs, before either draft/audit turn ends, checks every test file for fiat-failure stubs, absence-only assertions, and near-duplicate bodies; check-testid-locators-stop.mjs rejects any e2e-spec locator that queries by role/text/label/tag instead of data-testid, and any waitForNavigation()/networkidle wait that can race a multi-hop redirect — both shell out to gates/test_quality_checks.py, the SAME pure-Python implementation deterministic_verify uses below, not a second JS port of it; check-ac-residue-stop.mjs (Task 13) covers verify_ac_to_tests's OWN hard rules the same way — ledger-tamper/retired-deferred-AC-residue/completed-AC-protection/unattributed-test-attribution/ui_relevant-needs-e2e (gates/ac_residue_checks.py) plus write-scope-violation/wrote-nothing/e2e-only/missing-e2e (gates/write_scope_checks.py), the write-scope half using AIDW_BASELINE_COMMIT to compute this turn's own changed-paths set locally — so these are fixed in-turn instead of costing a whole redraft lap to discover<br/>Agents: ac-to-tests-draft → ac-to-tests-audit (scaffold-only rebuild)<br/>Gate: write-scope (a UI stack's playwright.config.* must set screenshot: 'on', content-checked, not just requested) + ledger-integrity + retired-residue + completed-AC protection + AC-coverage checks (incl. data-testid-only e2e locators + no waitForNavigation()/networkidle waits)<br/>Post-scaffold TDD-red gate: zero passing tests (first ticket) / eligible-AC tests red (later tickets)"]
    
    stage5["STAGE 5: MINIMAL CODE TO GREEN<br/>Implement least code to pass tests; delete code serving only retired ACs; reads any ER/architecture diagram before designing the data model/module structure, and any user_flow diagram before wiring navigation<br/>Same-turn Stop hook (sandbox-image/hooks/check-coverage-stop.mjs): before the draft turn ends, it replays the committed coverage-commands.json contract and checks it against the real line/branch threshold by shelling out to gates/coverage_parsing.py — the SAME pure-Python implementation deterministic_verify uses below, not a second JS port of it — then, only once coverage passes, checks per-AC test depth (fiat stubs, absence-only, near-duplicates, distinct-assertion-target count) via gates/test_quality_checks.py's ac_depth_report the same way check_ac_depth does, so either shortfall is closed in-turn instead of costing a whole audit+redraft round trip to discover; check-testid-locators-stop.mjs (shared with ac-to-tests/e2e) also runs here since this stage can add/edit an e2e spec for a wireframe gap found mid-stage, checking both the data-testid convention and the waitForNavigation()/networkidle wait pattern<br/>Agents: minimal-code-to-green-draft → minimal-code-to-green-audit<br/>Gate: 95% line+branch coverage CONTRACT REPLAY (full rebuild) + data-testid-only e2e locators + no waitForNavigation()/networkidle waits + DESIGN.md color-token conformance (when the effective DESIGN.md declares parseable color tokens)"]
    
    stage6["STAGE 6: REMEDIATION<br/>Pre-draft deterministic scan publishes fresh findings<br/>Draft fixes EVERY actionable finding, any severity (autopilot, write+bash);<br/>unfixable ones need a per-id reason in known_gaps<br/>Same-turn Stop hook (sandbox-image/hooks/check-remediation-stop.mjs): before the draft turn ends, reads the pre-draft repo-scan-latest.json + this turn's own final report (from the transcript) + a git diff/show against the stage's baseline commit, and runs the SAME evaluate_remediation deterministic_verify uses below via gates/remediation_evaluate_checks.py, not a second JS port of it<br/>Gate: deterministic re-scan blocks any unexplained actionable finding;<br/>baseline diff catches scanner-silencing + fix prompt (narrow re-close of only the still-blocking items, no full redraft) before the next report resubmission<br/>Stuck-fixer reset: the SAME blocking reason(s) twice running resets the draft session so the next attempt starts fresh<br/>Rebuild gate after."]
    
    harden["TEST HARDENING + E2E<br/>Run suite Nx, triage flakes, regression gate<br/>Stable-regression fix loop (4 laps) before the gate ends the run<br/>Boot the app, run playwright, harvest screenshots (copy batched into one exec, capped to avoid a command-length blowup on large runs)<br/>Retry cycles reuse the last PROVEN start_command/port/routes instead of re-discovering them via a fresh AI turn every reboot -- still fully reboots the app each time, just skips re-asking how<br/>Skips entirely (no boot, no fix loop) when tech-stack's own boot probe recorded this brownfield app as not startable -- skipped_reason carries that probe's own reason into exit.md<br/>Connectivity preflight: page probe for a broken frontend&lt;-&gt;API proxy/CORS<br/>pinning (a live app that 404s or fetch-fails is caught before the suite's<br/>own pass count would hide it) -- failure joins the fix loop<br/>Lighthouse perf + a11y scored against the live app (UI repos);<br/>scores below the configured floors join the fix loop<br/>Auth-enforcement gate (when the run's sign-in posture is enforce):<br/>probes every route + API unauthenticated; a 2xx on a protected route joins the fix loop (YOLO: no fix laps; exit criterion 7 still judges it);<br/>passes only when at least one route was proven protected; routes past the probe cap are counted, not probed<br/>Wireframe-coverage gate: every plan-approved wireframe must have a landed e2e<br/>screenshot AND an executed test, judged independently, matched by AC id (no route/slug fallback);<br/>either miss joins the fix loop; the reverse direction (a ui_related AC id an e2e test proves that<br/>no wireframe cites) also joins the fix loop (2026-09-24)<br/>data-testid-only locator gate: any e2e spec locating by role/text/label/tag instead of<br/>data-testid joins the fix loop; same for any waitForNavigation()/networkidle wait, which can<br/>race a multi-hop redirect or never resolve (same-turn Stop hook check-testid-locators-stop.mjs<br/>also nudges both during e2e-fix itself)<br/>E2E fix loop (8 laps); a failure records run_failure and routes INTO stage 8<br/>Operator lever `reset-e2e` (POST /api/sessions/actions, capped attempts): on a finished run, clears ONLY e2e's own state plus adversarial-compliance/metrics-exit (the two stages that read its evidence) and replays forward from remediation's rebuild placement -- far cheaper than rewinding all 3 stages when e2e alone was wrong or wrongly skipped"]
    
    stage7["STAGE 7: ADVERSARIAL COMPLIANCE<br/>Closes the back half: audits finished repo vs approved Plan + wireframes + ER/architecture/user_flow diagrams (entities/relationships/components/flow steps must be findable in the real code, same intent, cosmetic naming differences fine)<br/>Same-turn Stop hook (sandbox-image/hooks/check-adversarial-stop.mjs): before the draft turn ends, reads this turn's own final report from the transcript (no on-disk artifact for this stage) and runs the SAME evaluate_audit deterministic_verify uses below via gates/adversarial_audit_checks.py, not a second JS port of it<br/>Agent: adversarial-compliance-draft (read-only, full-repo review)<br/>Gate: deterministic claim-verification + fix prompt. Rebuild gate after<br/>(its provenance re-check re-runs ledger-integrity + retired-residue + completed-AC protection)."]
    
    readme["README LEG (metrics-exit)<br/>Writes/updates README.md per standard-readme, grounded in the code<br/>Deterministic structure check between laps (3); human-authored README left untouched<br/>Committed BEFORE the final scan so metrics cover it"]
    
    stage8["STAGE 8: METRICS + REPORT GATE + EXIT<br/>metrics_compute commits, then measures that HEAD: coverage contract replay, Code Health on a clean extraction of the SHA (code_health profile: the static tools that need no install and run no repo code -- no outdated/dotnet-docs/git-churn; cached per sha + toolchain + settings digest), AC execution, manifest completion<br/>report_gate: 16 structured exit criteria (0-14 with 6a/6b, exit_criteria.py) incl. Code Health and App Health floors (80); failing FIXABLE items go to report_fix (at most AIDW_REPORT_GATE_MAX_FIX_LAPS=2 laps, only while the failing set changes, 60-minute budget, none in YOLO) then r_report rebuild, e2e for UI apps, metrics_compute again<br/>report_fix guardrails: frozen tests and pre-run committed tests restored, no test-count drop, .ai-dev-workflow/** and the root .gitignore restored, shared suppression vocabulary (scanner/coverage config, inline skips, coverage pragmas, scanner/coverage/test-run excludes) checked; a violation sets the whole lap aside<br/>metrics-exit draft fills four capped slots only (PR title, change summary, needs setup, risk notes); the verdict is code<br/>Finalize: one Metrics Report (metrics_report.build_report, one Jinja2 template) = PR body = EXIT-REPORT.md = 09-metrics-exit.md = history/&lt;run&gt;-exit.md; JSON in dbo.metrics_reports + history/&lt;run&gt;-metrics-report.json; findings SARIF + SBOM committed; a PR failure never changes the verdict<br/>YOLO: same verdict, no fix laps, a not-merge-ready PR opens as a draft<br/>Headless exit code 4 = finished, not merge-ready; 3 = held for a person (a sign-in decision the run may not make itself)"]
    
    done["END<br/>Repo ready for merge or run_failure recorded"]
    
    session --> intake --> scaffold --> stage1 --> stage2
    stage2 --> stage3 --> stage4 --> stage5
    stage5 --> stage6 --> harden --> stage7 --> readme --> stage8 --> done
    
    scaffold -.->|suitable path| scaffold_fin --> stage1
    stage1 -.->|not ready, or rejected| stage1
    stage1 -.->|"tech-stack-first: no requirements typed yet — run ends after the stack is approved; the Requirements tab unlocks and its submit re-enters at intake"| done
    stage2 -.->|not ready, or rejected| stage2
    stage2 -.->|"zero-net-delta: no new/modified/deleted US/AC since the last approval — auto-ends, never reaches the gate"| done
    stage3 -.->|not ready, or rejected with PLAN-only feedback -- unreachable, no reject box| stage3
    stage3 -.->|"rejected via revised Requirements (the only path): restarts at Specification, not Plan's own draft"| stage2
    stage4 -.->|gate failure, 8 tries| stage4
    stage5 -.->|gate failure, 14 tries| stage5
    stage6 -.->|gate failure, 5 cycles| stage6
    harden -.->|e2e fix loop| harden
    stage7 -.->|gate failure, 6 tries| stage7
    stage8 -.->|report gate: fixable failures, at most 2 fix laps, not in YOLO| stage8
    
    stage4 -.->|verify cap| done
    stage5 -.->|verify cap| done
    stage6 -.->|verify cap| done
    stage7 -.->|verify cap| done
    stage8 -.->|cap| done
    stage4 -.->|rebuild cap: run_failure recorded| stage8
    stage5 -.->|rebuild cap: run_failure recorded| stage8
    stage6 -.->|rebuild cap: run_failure recorded| stage8
    stage7 -.->|rebuild cap: run_failure recorded| stage8
    harden -.->|failure: run_failure recorded| stage8
```

## Every file this pipeline writes into a target repo

| Path | Written by | Purpose |
|---|---|---|
| `AGENTS.md` | scaffold finalize, tech-stack | Cross-tool agent guidance. Created only if absent; an existing one is never overwritten, only appended to (one sentinel-guarded paragraph pointing at `.ai-dev-workflow/tech-stack.md`, plus one per detected ecosystem). |
| `.github/copilot-instructions.md` | scaffold finalize | Thin pointer to `AGENTS.md`. Created only if absent. |
| `DESIGN.md` | scaffold finalize | The effective design system (`repo_design_settings`'s per-repo override, else `org_settings`'s deployment-wide default) — operator-owned, so unlike AGENTS.md it's overwritten every run whenever it differs, never left to drift. No override and no org default set: skipped entirely, falling back to impeccable's own per-repo `document`-command generation. |
| `.ai-dev-workflow/manifest.json` | brownfield onboarding (after both baseline passes approve), app discovery, exit, scaffold finalize | Onboarding state, accepted app record, run summary, and the `toolchain` record. Co-owned — every writer goes through one read-modify-write helper. |
| `.ai-dev-workflow/tech-stack.md` | tech-stack | The detected stack, rendered. **This is the file `AGENTS.md` tells every agent to read first.** |
| `.ai-dev-workflow/tech-stack.approved.json` | tech-stack | Typed sidecar. Its presence is what makes a later run skip detection entirely. |
| `.ai-dev-workflow/raw-requirements.md`, `specification.md`, `plan.md` | record raw requirements, specification, plan | The reviewed artifacts (raw requirements are recorded verbatim, never redrafted). |
| `.ai-dev-workflow/01-requirements-prd.md` | requirements-prd stage (`requirements_prd.write_approved_prd`) | The maintained PRD — every round's raw delta merged into whatever PRD already exists, in a standard structure (Overview, Goals, Users, Functional/Non-Functional Requirements, Out of Scope, Open Questions, Revision History). Its round's declared changes (`PC-n`, removed/modified, explicit/implied) and diff go to `01-requirements-prd.changes.json`; scratch files live in `.ai-dev-workflow/prd/`. Seeded once from brownfield's reverse-engineered baseline (`_seed_baseline_prd`, first PRD only). |
| `.ai-dev-workflow/spec/ledger.json` | specification verify + approval, plan approval, metrics, exit finalize | Permanently stable US/AC ids — the sync target for every later traceability check — plus per-AC delivery provenance: `plan_step_ids` (plan approval), `coded_run_id/at` + `tested_run_id/at` + measured `test_ids` (metrics, regression-clean runs only), and `resolved_at`/`resolved_run_id` (exit finalize, only once `merge_ready` is true; bubbles up to a story once every live child AC is resolved). All three are cleared on spec approval when a criterion's wording genuinely changed — or when the model names the (unchanged-wording) AC in `bug_affected_ac_ids`, reopening a pure-implementation bug fix. Also carries `plan_step` entries (Plan's own ledger kind) and every entry's `last_reviewed_run_id`, the transcript-verified stamp proving an audit pass actually read the whole draft file it was revising, not just the part the feedback named. |
| `.ai-dev-workflow/spec/draft-specification.json` | specification draft + audit sessions (model-edited, real file tools) | This ticket's own delta sketchpad — only what's new or changed this round (new stories/criteria, or ones cited/retired), never the whole project. The model views and edits it directly across every lap; specification verify reads it back, resolves ids against the ledger, and writes the resolved delta back here on a pass. The FULL live specification is assembled separately, deterministically, from the ledger (`spec_ledger.render_live_user_stories`) — never from this file's own contents. |
| `.ai-dev-workflow/plan/_draft/steps.json`, `manifest.json`, `wireframes/*.html`, `diagrams/*.mmd` | plan draft + audit sessions (model-edited, real file tools) | The Plan's live sketchpad — steps, wireframe/diagram identity+citations, and one raw file per wireframe/diagram, all edited directly instead of retyped each redraft. Plan verify reads these back (validates against the ledger, checks disk-vs-manifest consistency, enforces retirement/stale-review rules), then resolves the clean copies below. A dedicated write-scope guard confines the model to this directory. |
| `.ai-dev-workflow/plan/diagrams/*.{mmd,svg}` | plan verify | Rendered Mermaid diagrams, resolved from `_draft/diagrams/`. |
| `.ai-dev-workflow/plan/wireframes/*.html` | plan verify | Self-contained HTML wireframes (UI plans only), resolved from `_draft/wireframes/` — open directly in a browser. |
| `.ai-dev-workflow/coverage-commands.json` | minimal-code-to-green | The coverage contract: per-stack command + artifact + format. Written by the draft, REPLAYED by the coverage gate — the gate deletes artifacts and re-runs each command itself, so the number is always machine-derived. It counts only if EVERY entry exits 0 and leaves a fresh, parseable artifact at its declared path: one broken entry fails coverage naming it, never measured around or persisted. |
| `.ai-dev-workflow/ledger.jsonl` | every node | Per-session action log, including token usage and toolchain installs. Reset each session. |
| `.ai-dev-workflow/quarantine/<run_id>/...` | ac-to-tests write-scope gate | A copy of any file the gate classified as an out-of-scope write, kept before it reverts the original — preserves evidence for a language this gate's test-path regex doesn't recognize, instead of silently deleting the model's work. Part of the same committed audit trail as everything else under `.ai-dev-workflow/`. |
| `.ai-dev-workflow/repo-scan-baseline.json` | repo scan baseline, exit finalize | The repository as it arrived, measured once per ticket and never re-measured mid-ticket (delete it to force an early re-baseline). Overwritten with that ticket's own final scan on a merge-ready (`completed`) exit, so the next ticket's delta panel starts from the last genuinely shipped state, not the project's original snapshot. Display only for the exit verdict: criterion 5 compares against the platform's baseline snapshot in checkpointed state, never this agent-writable file. |
| `.ai-dev-workflow/repo-scan-latest.json` | metrics-report | The same shape at the end of the run: deduplicated findings with severity, location, CVE and fix version, plus size/complexity/duplication/churn metrics and a health score. Findings carry no tool attribution — which tool found what lives in the report's `tools[]` run-health block. |
| `.ai-dev-workflow/repo-scan-delta.json` | metrics-report | Baseline versus latest: fixed, introduced, persisted, severity changes, and per-metric direction. Omitted, not faked, when no baseline exists. |
| `.ai-dev-workflow/history/<run_id>-metrics-report.json` | metrics-exit finalize | The run's Metrics Report model. A display copy: the authoritative copy is the `dbo.metrics_reports` row (stored with its sha256), which the Report tab renders. Carries what the rendered report caps: full blocker and criteria lists, `carried_over_ac_ids` (read by the next ticket's specification), raw numbers, the settings snapshot and toolchain digests. |
| `.ai-dev-workflow/history/<run_id>-findings.sarif` | metrics-exit finalize | SARIF 2.1.0 of the Code Health findings, built from normalized findings (`sarif.findings_to_sarif`, no code snippets). Linked from the report's Details line. |
| `.ai-dev-workflow/sbom.json` | metrics scan, committed at finalize | CycloneDX SBOM (syft). Linked from the report's Details line. |
| `.ai-dev-workflow/metrics-latest.json` | metrics-report | The scan and its delta, plus coverage, traceability and token totals. |
| `<solution-root>/Directory.Build.props` | tech-stack | .NET analyzers + `TreatWarningsAsErrors`. |
| `<python-root>/ruff.toml`, `<python-root>/mypy.ini` | tech-stack | Shared ruff + mypy baseline. |

The last two rows exist for one reason: an LLM reliably fixes what a deterministic tool *refuses to accept*, and treats everything else as advice. Each config is paired with a build command that fails on violation (see the R · REBUILD boxes above), which is what turns a lint finding into work the agent must complete.

Node/TS gets the same enforcement **without any file or dependency landing in the repo**: the ESLint toolchain (config + pinned plugins) is baked into the sandbox image at `/opt/aidw/lint`. Its security half (`eslint-plugin-security`, `eslint-plugin-sonarjs`) runs deterministically as `repo_scan`'s `eslint-security` adapter on every repo with a `package.json` — the findings land in the scan report and in Code Health (the Metrics Report's top issues and its findings SARIF). Installing lint devDependencies into a target repo is a mistake this pipeline made once — the root install re-resolved a pnpm workspace's peer graph, forked `drizzle-orm` into two incompatible peer-variant instances, and broke the repo's own build.

Two caveats worth stating rather than burying:

- **Severity is not uniform across ecosystems.** .NET runs `AnalysisLevel=latest-recommended` plus `AnalysisModeSecurity=All` (every Roslyn Security-category rule is a build error under `TreatWarningsAsErrors`). Node/TS (`typescript-eslint` strict) and Python (`mypy --strict`) start stricter. The strict lint/typecheck gates therefore run only at the full-scope R placements (post-codegen), where the fixer may refactor anything — the scaffold-only placement gates on compilation alone.
- **A repo that lints its own way keeps its own lint contract — for BUILDING.** Any ESLint config of the repo's own (any `.eslintrc*`, any `eslint.config.*`) makes the build-gate lint defer entirely. The `eslint-security` scan does NOT defer: a repo's own config governs its style, not whether it gets security-scanned.

A file already present and not written by this pipeline is left alone. Our own files carry a version stamp in their header and are replaced when the bundled template moves forward; a file without that header is treated as human-authored.

## DESIGN.md Brand Assets

A DESIGN.md may end its design with a `## Brand Assets` section (the heading is matched case-insensitively; the section runs to the next `## `). The platform downloads each asset into `design/assets/` before coding starts and renders `design/tokens.css` from the front matter, so the generated app uses the real logo, favicon and fonts. Three line forms are read, one asset per line:

```markdown
## Brand Assets

![logo](https://cdn.example.com/logo.svg)
![favicon](https://cdn.example.com/favicon.png)
[font: "Source Sans 3" 400 normal](https://cdn.example.com/source-sans-3-400.woff2)
```

- `![logo](URL)` and `![favicon](URL)`: one each. Each is png, jpg, webp, svg or ico (the file's actual bytes are checked, not its name).
- `[font: "Family Name" WEIGHT STYLE](URL)`: the family in double quotes; WEIGHT is a number or a range (`100 900`, default 400); STYLE is `normal` or `italic` (default `normal`). A font is woff2/woff/ttf/otf and becomes an `@font-face` in `tokens.css`.
- URLs must be `https`. A URL that carries a signed-URL query parameter is a lint error, because the link would leak a credential and expire.
- A lint error (malformed font label, non-https or signed URL, duplicate asset, unsafe CSS value) turns the design checks off for the run and is listed as a notice in the Metrics Report; a line with an unknown role is only a warning; an asset that cannot be fetched or is not the type its role needs is skipped, also with a notice, and the rest still apply.

The model is told these rules (`design_system_segment.md`) and the checks enforce them: colors only through `var(--color-*)` tokens, `tokens.css` loaded, the brand fonts actually rendering, and the logo and favicon served byte-identical.

## The stage template every box shares

Most of the boxes above are the same generated subgraph, built from one `StageSpec` entry in [agent/src/graph.py](../agent/src/graph.py). Adding a stage means adding a spec, not rewiring the graph.

Every LLM prompt in the pipeline is an editable markdown file under [agent/src/prompts/](../agent/src/prompts/) — see its README for the file-to-stage index. Edit a prompt, restart the agent, done (prompts are cached at first load).

```mermaid
flowchart LR
    d["DRAFT<br/>LLM produces the artifact.<br/>Optional short-circuits: hydrate from an<br/>existing repo file, or capture a baseline commit.<br/>The repo-file short-circuit is skipped on a<br/>REJECTED redraft, which always goes to a real LLM<br/>call so the feedback (below) can actually reach it<br/>(baseline-commit's own owning stages have no human<br/>gate, so they can never reach a rejected state).<br/>Optional reframing: adjust the draft prompt from a<br/>repo file check without skipping the draft itself<br/>(e.g. specification's ticket-mode baseline check).<br/>A prior human gate rejection's feedback is<br/>folded in the same way."]
    a["AUDIT<br/>A separately configured model revises<br/>the draft adversarially. Optional — only<br/>specification, plan, ac-to-tests and<br/>minimal-code-to-green configure one; every<br/>other stage goes straight from draft to verify/gate.<br/>Also skipped, even on a stage that configures one,<br/>whenever the session's code_gen_mode isn't<br/>mission_critical (yolo/draft_verify) — GraphState.<br/>code_gen_mode, routed by _wire_stage's conditional<br/>edges (Part 3 Task 2)."]
    v["VERIFY<br/>A real script or parse.<br/>Never LLM self-attestation.<br/>Optional per stage.<br/>Also skipped entirely in yolo mode, regardless of<br/>whether the stage configures one."]
    g["GATE<br/>LangGraph interrupt() pauses<br/>here until a human approves<br/>or rejects with feedback.<br/>tech-stack, specification and plan set<br/>requires_human_gate — the greenfield<br/>stack picker is a separate, one-time<br/>interrupt outside this template."]
    aa["AUTO-APPROVE<br/>Clarification-cycle safety cap hit:<br/>skips the audit and the human gate —<br/>never the deterministic verify. Approval is<br/>persisted only after verify passes."]
    e["ESCALATE<br/>Verify cap exhausted. The run ENDs with<br/>run_failure recorded (ledger + commit + push).<br/>Never auto-approved past a failed<br/>deterministic gate. Counters reset for resubmit.<br/>Verify verdicts tagged infra_error (the platform<br/>could not measure, e.g. the coverage gate's test-run<br/>evidence missing) spend a separate small budget<br/>(VERIFY_INFRA_RETRY_CAP, default 2) instead of the<br/>stage's verify laps, and escalate as<br/>failure_type=infra_transient — resumable."]
    nw["NO NEW WORK<br/>Specification only: verify passed AND classifies<br/>zero net US/AC delta (all unchanged, nothing newly<br/>retired) vs. the last approved spec. The run ENDs<br/>automatically, before the gate — content did NOT<br/>fail, so nothing is revoked or reset. Closes via<br/>git_ops.record_run_failure(status='rejected'), the<br/>same choke point ESCALATE uses, never a direct DB<br/>call. Dead-but-harmless wiring on every other stage."]
    ie["DRAFT-ESCALATE<br/>Copilot session failure survived infra_retry's<br/>own backoff attempts (quota/timeout/429) — never<br/>charged against cycle_count. run_failure tagged<br/>failure_type=infra_transient/quota_exhausted,<br/>not gate_exhausted. Wired for every stage,<br/>including tech-stack, the one with no verify."]
    q(["Not ready: emit clarifying questions, end the run"])

    d -->|"readiness + mission_critical (stage has audit)"| a
    d -->|"readiness + verify enabled, audit skipped or absent (stage has verify)"| v
    d -->|"readiness, audit + verify both skipped or absent"| g
    d -->|cap reached| aa
    d -->|not ready| q
    d -.->|infra exhausted| ie
    a -->|"verify enabled (stage has verify)"| v
    a -->|no verify| g
    v -->|passed| g
    v -.->|"passed, zero net delta (specification only)"| nw
    v -.->|failed, retries left| d
    v -->|failed at cap| e
    e --> theend(["END"])
    nw --> theend
    ie --> theend
    g -->|approved| next["next stage"]
    g -.->|rejected, with feedback| d
    aa -->|stage has a verify| v
    aa -->|no verify| next
```

Two of the three human-gated stages carry a documented exception to `g -.->|rejected, with feedback| d`: **specification** and **plan** have no reject/feedback box at all (Requirements is the sole source of truth) — Approve is the gate's only button, and the Requirements tab's Submit resolves whichever of the two is open instead. For specification this still lands on `d` (its own draft, rebuilt from the revised requirements). For **plan** it does not: plan's draft reads the *approved specification*, not raw requirements, so redrafting plan alone against a stale spec would leave the revision unreflected. Submitting Requirements while the Specification or Plan gate is open instead sets `GraphState.restart_from_requirements` and routes `g` to **requirements-prd's own draft node** — the correction is re-merged into the PRD from this round's base (never stacked onto the already-merged PRD), then the cascade (spec redrafts, a human re-approves it, only then does plan draft again) applies the change. The flag is cleared the next time any stage's gate reaches genuine approval, so a later plain Approve on Plan's gate is unaffected. Plan's own stage status is forced to `not_started` here too (not left at the rejection's default `needs_clarification`, which the tab-pill dot renders identically to "awaiting review") -- it isn't waiting on anyone, it's stale and will redraft once Specification is re-approved; this is also what PlanView's `isStale` banner keys off.

Cross-cutting behavior that is not drawn above, because it happens in nearly every node: state is persisted to the sandbox repo and committed after each audit, verify and gate — and every successful commit is pushed to the single, repo-shared `ai-dev-workflow` work branch on origin (`--force-with-lease`, not plain `--force` — WS0's single-branch migration means every session/user on a repo shares this one branch, so a losing race is rejected instead of silently overwriting another session's already-pushed commits; a failed push is logged, surfaced in the UI via streamed `last_push` state, and never blocks the run). Generated source code is committed separately (`git add -A`) at every green rebuild and after each quality/security/dependency fix round, so the pushed branch always carries the code, not just the artifacts. Every LLM node appends a ledger entry with its token usage; a fresh run always re-enters at `intake`, abandoning any interrupt a previous run left open. Each of those code commits also kicks a display-only background full-profile scan, collected non-blocking at the next node boundary, so the metrics bar (including its running $ Cost chip, re-summed from the ledger) tracks the code as it churns instead of going stale between the gate scans — the gates' own scans stay authoritative.

### Per-stage model legs

[agent/config/models.yaml](../agent/config/models.yaml) is the only source of truth. For each stage it
names a draft model and, on the stages that have one, an audit or fix model, once per provider
(Claude and Copilot). Read that file for the current defaults; this page does not copy them.

### Per-stage skills, commands and agents

Skills reach the sandbox CLI via `--plugin-dir` flags ([agent/src/config.py](../agent/src/config.py)'s
`COPILOT_PLUGIN_DIRECTORIES`, content vendored at pinned commits by
[agent/sandbox-image/plugins/vendor/](../agent/sandbox-image/plugins/vendor/vendor-lock.json)), plus the
CLI's own bundled built-ins (`code-review`, `security-review`, `simplify`). **Required** entries are
enforced deterministically by [agent/src/gates/skill_gate.py](../agent/src/gates/skill_gate.py) against
the session's own transcript — never the model's self-report — with `REQUIRED_SKILLS_BY_STAGE` as the
source of truth; a miss fails the verify lap with feedback and a session reset (evidence already
persisted from earlier laps stays credited). `agent:<name>` means a Task-tool subagent launch rather
than a Skill invocation. Verification works under the Claude provider (transcript parse); Copilot
fails open (no readable session log). Every stage's persisted skills evidence also records the
`provider` that ran it.

| Stage | Required (gate-enforced) | Encouraged (prompt-mandated, not gated) | Source |
|---|---|---|---|
| brownfield-spec | brainstorming, grill-me | spec-sync, grill-with-docs | superpowers, mattpocock, first-party |
| brownfield-plan | writing-plans | — | superpowers |
| tech-stack | — | tech-stack-conventions | first-party |
| specification | brainstorming, grill-me | spec-sync, grill-with-docs; audit: ponytail | superpowers, mattpocock, first-party, ponytail |
| plan | writing-plans | audit: ponytail | superpowers, ponytail |
| ac-to-tests | test-driven-development | ac-to-tests | superpowers, first-party |
| minimal-code-to-green | executing-plans, requesting-code-review, verification-before-completion, code-review (+ ponytail when no ponytail hook runs: Copilot, or the hook switched off) | subagent-driven-development, dispatching-parallel-agents; UI repos: frontend-design + impeccable segments; bug tickets: systematic-debugging + diagnosing-bugs | superpowers, ponytail, CLI built-in, frontend-design, impeccable, mattpocock |
| remediation | agent:code-simplifier, security-review | quality-triage, security-triage, license-audit, improve-codebase-architecture | code-simplifier, CLI built-in / awesome-copilot, first-party, mattpocock |
| adversarial-compliance | receiving-code-review, verification-before-completion | fix pass: systematic-debugging | superpowers |
| metrics-exit | — | caveman (exit report) | caveman |
| e2e (node cluster) | — (deterministic lighthouse perf/a11y floors gate the fix loop) | fix laps: systematic-debugging, diagnosing-bugs | Lighthouse, ZAP and the probes (appscan container), superpowers, mattpocock |
| fix nodes (rebuild / test-hardening) | — | systematic-debugging, diagnosing-bugs | superpowers, mattpocock |

The mattpocock skills start prompt-encouraged; promotion to required is decided from the per-run
skills evidence (`invoked`/`unsubstantiated`), not upfront. `grill-me` was promoted this way
(2026-08-31, after a live run shipped a spec with zero Skill calls); `grill-with-docs`,
`diagnosing-bugs` and `improve-codebase-architecture` remain encouraged-only. `grill-me`'s entire
SKILL.md body is a redirect to `grilling` -- the skill gate accepts either name as satisfying the
requirement (agent/src/gates/skill_gate.py's `_SKILL_ALIASES`), since a model that calls `grilling`
directly still ran the real interview.
Bug-ticket conditionality comes from the specification stage's `work_kind` classification
(schemas.Specification), which gates minimal-code-to-green's reproduce-first debugging segment.
