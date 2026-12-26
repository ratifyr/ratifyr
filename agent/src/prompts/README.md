# Pipeline prompts

Every LLM prompt in the pipeline lives here as a plain markdown file — edit freely, then restart
the agent (prompts are cached at first load via `lru_cache` in `src/prompt_loader.py`).

`global_system_segment.md` is the one global system prompt: `load_prompt` prepends it to every
non-`_segment` prompt (and `custom_agent_loader` to every `agents/*.md` body), so its writing
rules -- and its git rule for every code-writing turn -- reach every LLM instruction. `_segment` files are exempt because they are concatenated
into already-injected prompts. It must not contain a `---` line (would break `load_prompt_pair`).

Naming: `<stage-id>_<purpose>.md`.
- `draft` — writes the stage's artifact.
- `audit` — adversarial second-opinion pass by a separately configured model (`agent/config/models.yaml`); the auditor **fixes the artifact directly** — its revised output replaces the draft. Only specification, plan, ac-to-tests, and minimal-code-to-green have one.
- Files with a `---` separator line are system/human pairs (`load_prompt_pair`): text above `---` is the system prompt, below is the human message template with `<<placeholder>>` tokens filled at runtime.

Raw requirements have no prompt at all: the human's text is recorded verbatim by a deterministic
node (`record_raw_requirements` in `src/graph.py`) and the specification stage does the processing.

| File | Stage | Role |
|---|---|---|
| `global_system_segment.md` | every stage | global writing rules (plain language, minimal prose) and the one git rule (the platform commits; never run git add/commit/stash/init -- Auth Phase 3a, R8), injected by `load_prompt` |
| `minimal_code_to_green_ponytail_skill_segment.md` | minimal-code-to-green | appended only when no ponytail hook runs (Copilot, or the hook switched off) -- tells the draft to load ponytail through the Skill tool |
| `cli_resume_continuation_segment.md` | every stage | sent instead of the whole prompt when an infra/timeout retry re-sends an interrupted turn into the same resumed CLI session (`claude_chat_model.py`) |
| `audit_convergence_segment.md` | every audited stage (audit) | appended by `make_audit_node` on a later audit pass (an audit already completed this run and the stage went back for another lap): only unfixed earlier findings, regressions and compile/run/attribution breaks may block; new polish goes to the non-blocking `advisory_findings` |
| `brownfield_baseline_draft.md` | brownfield-baseline | pre-existing system baseline |
| `tech_stack_draft.md` | tech-stack | detect languages/frameworks (Tech Stack tab's fresh-detection path) |
| `tech_stack_extract.md` | tech-stack | one-shot JSON extraction from the tab's saved/approved markdown |
| `specification_draft.md` / `specification_audit.md` | specification | user stories + acceptance criteria |
| `specification_ticket_mode_segment.md` | specification | ticket-mode: expand the existing ledger baseline, scoped to this ticket, instead of a from-scratch read |
| `specification_access_segment.md` | specification (draft + audit) | the story-access tagging rules (`access` / `roles` per story this ticket adds or changes), with the role catalog / posture / sign-in setting placeholders (`<<roles>>` / `<<posture>>` / `<<auth_mode>>`); appended only under posture `enforce` or `preserve` (`graph._spec_access_message`) |
| `gate_resubmit_specification_segment.md` / `gate_resubmit_plan_segment.md` | specification / plan | reviewer feedback for a redraft when the Requirements tab resubmits while that gate is open (`src/review_view.py`) |
| `gate_policy_updated_segment.md` | specification | reviewer feedback for the redraft after the review's "Setting changed — redraft" (policy conflicts settled in Repository Settings) |
| `gate_auth_change_unacknowledged_segment.md` | specification | reviewer feedback when an approval of a sign-in change arrived without the admin acknowledgment `post_review` records (only a forged or raced resume) |
| `gate_access_loosening_unacknowledged_segment.md` | plan | reviewer feedback when an approval of a plan whose access rules are broader than the verified ones (or couldn't be compared with them) arrived without the admin approval `post_review` records (a forged or raced resume, or a payload from before the deploy) |
| `plan_draft.md` / `plan_audit.md` | plan | implementation plan, diagrams, wireframes |
| `plan_greenfield_segment.md` | plan | greenfield: scaffold-first milestone segment |
| `plan_ticket_mode_segment.md` | plan | ticket-mode: extend the existing approved Plan baseline, scoped to this ticket, instead of a from-scratch read |
| `plan_access_rules_segment.md` | plan draft | how the plan writes `_draft/access-rules.json` (this ticket's changes; unmentioned live rules are kept; platform-numbered `AR-n` ids; never broader than the cited stories, live rules included; a changed rule cites this ticket's stories plus its live version's; a deferred story needs no rule; catalog roles; the allowlist; a loosening needs an admin at the Plan review), with the live rules (the merged matrix rows folded with this work branch's own unmerged rows, from the DB), this ticket's stories' access (deferred ones marked) and the role catalog rendered in (`graph._plan_access_rules_message`) -- posture `enforce` or `preserve` |
| `ac_to_tests_draft.md` / `ac_to_tests_audit.md` | ac-to-tests | acceptance criteria → failing tests |
| `ac_to_tests_greenfield_segment.md` | ac-to-tests | greenfield: test-scaffolding-only segment (app may not exist yet) |
| `ac_to_tests_ticket_mode_segment.md` | ac-to-tests | ticket-mode: scope test-writing to this ticket's own ACs, not the ledger's whole-project active list |
| `e2e_execution_model_segment.md` | ac-to-tests (draft + audit) / e2e (fix) | how the platform runs the browser suite: `--workers=<<workers>>` (live `AIDW_E2E_PLAYWRIGHT_WORKERS`) against one app whose data persists across specs; injected only for a UI stack |
| `ac_test_run.md` | ac-to-tests | run the just-written suite and report RED/GREEN per AC |
| `ac_to_tests_compile_redraft_segment.md` | ac-to-tests | redraft feedback when the Red Gate proves the approved tests don't compile (build errors + the fixer's test diff) |
| `ac_to_tests_vacuous_red_redraft_segment.md` | ac-to-tests | redraft feedback when approved tests still pass after a scaffold fix lap, so they can never watch-fail (the passing test names) |
| `minimal_code_to_green_draft.md` / `minimal_code_to_green_audit.md` | minimal-code-to-green | minimal code to pass tests |
| `minimal_code_to_green_brownfield_segment.md` | minimal-code-to-green | brownfield: extend this repo's existing code conventions instead of assuming a blank repo |
| `design_precedence_segment.md` | specification (draft + audit), plan audit | DESIGN.md outranks a requirement's visual detail: criteria use the closest token and record the change in `assumptions`; same conditions as the design segment, built by `graph.design_precedence_segments` |
| `design_system_segment.md` / `responsive_segment.md` | plan, minimal-code-to-green (draft + audit), remediation, verify-fix and targeted-fix laps, e2e-fix | the DESIGN.md token/asset rules and the responsive layout rules the static and runtime design checks enforce; UI stacks only, built by `graph.design_segments` (the design one only with a lint-clean `state["design"]` snapshot, the responsive one on any run that has the `design` key) |
| `minimal_code_to_green_structural_preflight_segment.md` | minimal-code-to-green | the code gate's integration checks (OpenTelemetry, a hosted and called backend) already fail on the app as it stands, before the draft (`test_coverage_gate.structural_preflight`) |
| `auth_requirement_segment.md` | spec / plan / ac-to-tests / minimal-code-to-green / brownfield-spec / brownfield-plan / remediation / adversarial-compliance drafts, spec / plan / ac-to-tests / minimal-code-to-green audits, every fixer (remediation and adversarial-compliance verify-fix, targeted-fix, test-hardening fix, e2e-fix, rebuild build-fix, report-fix) | the enforced sign-in policy: one auth path, allowlist, role catalog (role values whole; display names and descriptions capped, descriptions by `AIDW_ROLE_DESCRIPTION_MAX_CHARS`), this run's approved access rules (`<<access_rules>>`: `access_rules.rules_table`, or `access_rules_pending_segment.md` before the plan is approved, P15; never remove or widen an existing guard), test personas, precedence, never pin the identity provider's host -- posture `enforce`, chosen by `graph.policy_segments` |
| `test_users_segment.md` | the same prompts as `auth_requirement_segment.md` | how tests use the personas (`@as:<slug>` tags, role-boundary negatives) -- posture `enforce` |
| `auth_roles_empty_segment.md` | the same prompts as `auth_requirement_segment.md`, and requirements-prd | the role catalog's line when the repository has no roles (`graph._roles_table`) |
| `access_rules_pending_segment.md` | the same prompts as `auth_requirement_segment.md` | the `<<access_rules>>` line of `auth_requirement_segment.md` and `preserve_auth_segment.md` before this run's plan is approved (`graph._access_rules_text`, P15) |
| `preserve_auth_segment.md` | the same prompts as `auth_requirement_segment.md` | keep the app's own sign-in, guard new routes the existing way, this run's approved access rules (`<<access_rules>>`, as in `auth_requirement_segment.md`, A16), remove `AIDW_*` leftovers -- posture `preserve` |
| `preserve_no_evidence_segment.md` | the same prompts as `preserve_auth_segment.md` | the preserve segment's sign-in line when no registration point was recorded (`graph._preserve_text`) |
| `auth_fixer_guardrails_segment.md` | remediation draft, remediation and adversarial-compliance verify-fix, targeted-fix, test-hardening fix, e2e-fix, rebuild build-fix, report-fix | never remove or broaden a guard, never add an anonymous route, fix over-restriction with exactly the roles the route's access rule names (a route no rule names keeps its guard; never a role the rule doesn't name, A43), and a persona refused on a screen its roles don't allow is not a defect (R123) -- posture `enforce` |
| `auth_conflict_detection_segment.md` | requirements-prd | record requirements that conflict with the sign-in policy (`policy_conflicts`) and sign-in change requests (`auth_change_requested`) -- posture `enforce`, `preserve` or `off` (under `off` it still records a sign-in change request, R151) |
| `coverage_run.md` | minimal-code-to-green | replay the coverage contract and report the measured numbers |
| `remediation_draft.md` | remediation | fix or explain every gating finding |
| `remediation_ticket_mode_segment.md` | remediation | ticket-mode: carry an earlier ticket's own accepted `known_gaps` reasoning forward instead of re-investigating it from scratch |
| `adversarial_audit_draft.md` | adversarial-audit | adversarial code audit |
| `adversarial_compliance_fix.md` | adversarial-compliance | write-capable pass closing the compliance audit's divergences |
| `license_audit_draft.md` | license-audit | license compliance |
| `test_hardening_run.md` / `test_hardening_fix.md` | test-hardening | run the suite N× / fix the flakes it caught |
| `test_hardening_flake_triage.md` | test-hardening | flaky-test triage |
| `e2e_run.md` | e2e | route discovery: routes + API routes, read from the routing source (never starts the app) |
| `e2e_fix.md` | e2e | fix failing Playwright tests |
| `rebuild_verify.md` | rebuild (R placements) | verify the build/lint state before and after fixes |
| `readme_draft.md` | metrics-exit (readme leg) | write/update the repo README per standard-readme |
| `memory_segment.md` | ac-to-tests / minimal-code-to-green / remediation | read + append the repo's durable memory file |
| `exit_draft.md` | metrics-exit | the four Metrics Report slots the model writes (PR title, change summary, needs setup, risk notes); its input is the report model as data, its caps are rendered from `metrics_report` |
| `session_title.md` | session bookkeeping | one-line session title from the requirements |
| `rebuild_build_fix.md` | rebuild (R placements) | build-failure fixes |
| `rebuild_frozen_tests_segment.md` | rebuild (Red Gate) | tells the scaffold-only fixer which approved test files are frozen and what to do when only a test edit makes the build pass |
| `report_fix.md` | metrics-exit (report gate) | one write-capable fix lap on the exit criteria the final report gate found failing: the fixable items as a labelled JSON data block (cut by `AIDW_REBUILD_GATING_FINDINGS_MAX` / `AIDW_REBUILD_FINDING_MESSAGE_CHARS`; each item's masked failure output, `detail`, by `AIDW_REPORT_FIX_DETAIL_CHARS`), the frozen files (the approved tests, the tests that predate the run and, under preserve with no admin auth-change acknowledgment, the app's own sign-in files, R107), and the guardrails that set a violating lap aside; the sign-in policy segments come before it (graph.policy_segments) |

Not in this directory: per-placement rebuild addendums (`RebuildSpec.fix_prompt_addendum`, set
where each R placement is wired in `src/graph.py`) — placement config, not prompt copy.
