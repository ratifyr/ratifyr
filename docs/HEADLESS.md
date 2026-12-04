# Headless runs

A headless run drives the whole pipeline from the command line, with no UI. It runs on the
operator's own model access and is billed there: the Anthropic API key under the Claude provider,
or the GitHub Copilot seat behind `GITHUB_TOKEN` under the Copilot provider (`AGENT_PROVIDER`).
A full run makes many model calls across its stages, so set a spend limit first.

## Headless runner (full pipeline, no UI)

Run the entire graph programmatically for a repo/branch — spec and plan auto-approve, clarifying
questions are disallowed (drafts are told to make and record assumptions), a greenfield repo's
tech-stack picker auto-selects via `--greenfield-stack`/`AIDW_GREENFIELD_STACK` instead of pausing
(rejected instead if neither is set, since headless has no interrupt to answer), and any failure
ENDs the run with `run_failure` in the JSON report:

```bash
cd agent && uv run python run_headless.py <owner> <repo> <branch> --requirements-file req.md
```

Needs `E2E_GITHUB_TOKEN` (clone + push, so it must have push scope) and the provider's own
credential, `ANTHROPIC_API_KEY` (Claude) or `GITHUB_TOKEN` (Copilot), in the root `.env`. Writes a JSON summary to `agent/agent-work/headless-<thread>.json`; exit codes (`report_gate_nodes.headless_exit_code`): 0 merge-ready; 4 finished, not merge-ready; 3
held for a person -- a sign-in decision the run may not make itself (the summary's `error` names
it: `posture_needs_admin` -- the sign-in posture couldn't be read or the stack was left unapproved (no posture waits for an admin's decision: with none it enforces), `posture_needs_ack` -- someone with write access must acknowledge the sign-in setting once, `auth_change_needs_admin`, `access_loosening_needs_admin` -- a repository admin must approve a plan whose access rules are broader than the verified ones (or couldn't be compared with them) at that thread's Plan review: the UI, or `POST /sessions/<thread id>/review` with an admin's token on an agent server sharing the run's checkpoint database; a re-run holds again); 2 a pre-flight refusal (bad arguments,
missing tokens, settings that can't be seeded, another run holding the thread, another ticket still open on the repo); 1 anything else. A run that ends with neither a verdict nor a hold closes its own session row. Expect hours of wall time and real model spend for a full run.
