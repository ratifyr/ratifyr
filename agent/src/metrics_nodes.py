"""metrics-report -- deterministic metrics + traceability matrix + token tracking. No LLM at all, except
the README writer (readme_write_node).

The tool-running half now lives in src/repo_scan.py, which runs the whole licence-vetted tool set
offline, deduplicates findings across tools, and returns one structured report. metrics-report is where that
report becomes the *final* repo metrics, alongside the delta against the baseline measured at the
top of the graph -- the improvement story, not just the end state.

Verification status: NOT exercised against a real sandbox, same caveat as quality-remediation/security-remediation/audit-cluster/test-hardening. The
scanner's own pure half is self-checked (`uv run python -m src.repo_scan`).
"""

from __future__ import annotations

import json
import logging
import re
import shlex
from dataclasses import replace
from datetime import datetime, timezone
from typing import Any

from langchain_core.messages import HumanMessage, SystemMessage
from .prompt_loader import load_prompt_pair, render_prompt
from langchain_core.runnables import RunnableConfig

from . import config as workflow_config
from . import agent_sweep, exit_criteria, git_ops, model_config, repo_files, repo_scan, spec_ledger, test_inventory, workflow_persistence
from . import fixer_guard, start_file, tech_stack_detect
from .gates import readme_gate
from .gates.remediation_gate import accounted_for
from .schemas import presence_values as _presence_values
from .chat_model import get_chat_model_for_thread, lap_role
from .cli_agent_exec import merge_usage
from .sandbox import registry as sandbox_registry
from .sandbox.factory import get_sandbox_provider

logger = logging.getLogger(__name__)

METRICS_LATEST_PATH = ".ai-dev-workflow/metrics-latest.json"
TRACEABILITY_MATRIX_PATH = "traceability-matrix.md"

# Regression gate tolerances: a coverage/health movement smaller than this is scan noise (jscpd is
# LOC-sensitive, tool DBs drift), not a regression worth blocking a run over. Health tolerance sits
# below one new medium finding's penalty (3), so a single real new medium still blocks. All three
# centralized into config.py during the Org Settings migration -- MAX_DUPLICATION_PERCENT was
# previously a SEPARATE declaration from repo_scan.py's own (different env var name,
# QUALITY_MAX_DUPLICATION_PERCENT vs this file's MAX_DUPLICATION_PERCENT, same conceptual
# threshold against the same jscpd-measured duplication_percent value) -- unified onto
# repo_scan.py's env var name since that's the one the primary scan-time gate already used.
_METRICS_GATE_MAX_ATTEMPTS = 2  # one automatic re-scan for tool flake, then fail



async def _supply_chain_delta(provider: Any, thread_id: str) -> dict[str, Any] | None:
    """Which packages this run added, removed or upgraded -- or None when it cannot be determined.

    Reads the two SBOM snapshots rather than the scan reports: component identity is what syft
    reports reliably, whereas its `dependencies` graph is too sparse on this stack to attribute
    ancestry (see repo_scan.sbom_ancestry). None, never an empty diff, when either side is missing:
    "no baseline SBOM" and "nothing changed" are different facts.
    """
    async def _load(path: str) -> dict[str, Any] | None:
        """One SBOM snapshot from the repo as parsed JSON, or None when it is missing or unparseable."""
        raw = await repo_files.read_repo_file(provider, thread_id, path)
        if raw is None:
            return None
        try:
            return json.loads(raw)
        except json.JSONDecodeError:
            return None

    return repo_scan.supply_chain_diff(
        await _load(repo_scan.SBOM_BASELINE_PATH), await _load(repo_scan.SBOM_PATH)
    )


async def _read_baseline(provider: Any, thread_id: str) -> dict[str, Any] | None:
    """The baseline written once at the top of the graph by repo_scan_baseline_node. Absent on a
    repo that ran the pipeline before repo_scan existed -- in which case the delta is omitted with
    a reason, never fabricated as a zero-delta."""
    raw = await repo_files.read_repo_file(provider, thread_id, repo_scan.BASELINE_PATH)
    if raw is None:
        return None
    try:
        return json.loads(raw)
    except json.JSONDecodeError:
        return None


def _github_file_url(owner: str | None, repo: str | None, commit_sha: str | None, path: str) -> str | None:
    """A GitHub blob URL for the file at that commit, or None without an owner, repo and commit."""
    if not (owner and repo and commit_sha):
        return None
    return f"https://github.com/{owner}/{repo}/blob/{commit_sha}/{path}"


def _ac_test_rows(ac: dict[str, Any], exec_row: dict[str, Any]) -> list[dict[str, Any]]:
    """One AC's test rows for the traceability matrix. Pure."""
    test_plan = ac.get("test_plan") or {}
    per_test_kind = test_plan.get("per_test_kind") or {}
    # Per-test pass/fail isn't durably stored anywhere (only this AC-level aggregate is) --
    # every test row under one AC shares this same classification, a documented simplification.
    if exec_row.get("status") == "pass":
        evidence = "flaky" if exec_row.get("flaky") else "solidly verified"
    elif exec_row.get("status") == "fail":
        evidence = "failing"
    else:
        evidence = "unverified"
    # "Covered" = this AC is linked to tests. Prefer the ledger's persisted attribution (test_ids,
    # written by a PRIOR run's stamp_delivery) unioned with THIS run's measured runner attribution
    # on a pass (per_ac[id].test_names) -- the exact set stamp_delivery writes at exit-finalize.
    # metrics_compute builds this summary BEFORE that stamp, so without the measured names a
    # greenfield run's own passing ACs read "untested" until the next run re-reads a now-stamped
    # ledger (run bd128188 showed 0/24 covered though every AC passed with attributed tests). The
    # union keeps the live metric equal to the committed matrix (exit-finalize, post-stamp) and is
    # idempotent there: test_ids already equals test_names, so the dedup collapses them.
    measured_names = (exec_row.get("test_names") or []) if exec_row.get("status") == "pass" else []
    attributed_names = list(dict.fromkeys([*(ac.get("test_ids") or []), *measured_names]))
    return [
        {
            "test_name": name,
            "kind": per_test_kind.get(name, "unknown"),
            "ui_relevant": bool(test_plan.get("ui_relevant")),
            "categories": ", ".join(test_plan.get("categories") or []),
            "evidence": evidence,
        }
        for name in attributed_names
    ]


def _traceability_rows(
    entries: list[dict[str, Any]],
    ac_execution: dict[str, Any] | None,
    owner: str | None,
    repo: str | None,
    commit_sha: str | None,
) -> list[dict[str, Any]]:
    """Pure half of the matrix build, self-checked in _demo(). Sourced entirely from the ledger's
    own already-attributed fields (test_ids, files, test_plan, plan_step_ids) rather than
    re-deriving coverage by grepping test files for id mentions -- the ledger's `test_ids` (measured
    runner attribution, spec_ledger.stamp_delivery) is strictly better evidence than a text-search
    heuristic, so the old grep-based version is retired along with it.
    """
    by_id = {e["id"]: e for e in entries if e.get("id")}
    ac_entries = [e for e in entries if e.get("kind") == "acceptance_criterion" and e.get("status") != "retired"]
    per_ac_execution = (ac_execution or {}).get("per_ac") or {}
    return [_traceability_row(ac, by_id, per_ac_execution, owner, repo, commit_sha) for ac in ac_entries]


def _traceability_row(
    ac: dict[str, Any],
    by_id: dict[str, Any],
    per_ac_execution: dict[str, Any],
    owner: str | None,
    repo: str | None,
    commit_sha: str | None,
) -> dict[str, Any]:
    """One acceptance criterion's matrix row: its story, plan items, change, tests and files."""
    ac_id = ac["id"]
    us = by_id.get(ac.get("parent_us_id")) or {}
    plan_items = [by_id[pid] for pid in (ac.get("plan_step_ids") or []) if pid in by_id]
    first_seen_at = ac.get("first_seen_at")
    last_revised_at = ac.get("last_revised_at")
    change = "new" if (not last_revised_at or last_revised_at == first_seen_at) else "modified"
    change_date = last_revised_at or first_seen_at

    test_rows = _ac_test_rows(ac, per_ac_execution.get(ac_id) or {})
    file_rows = _ac_file_rows(ac, owner, repo, commit_sha)

    return {
        "ac_id": ac_id,
        "description": ac.get("description", ""),
        "us_id": ac.get("parent_us_id", ""),
        "us_title": us.get("title", ""),
        "plan_items": [{"id": p["id"], "description": p.get("description", "")} for p in plan_items],
        "ui_related": bool(ac.get("ui_related")),
        "infrastructure_related": any(p.get("step_kind") == "infrastructure" for p in plan_items),
        "change": change,
        "change_date": change_date,
        "is_deferred": ac.get("status") == "deferred",
        "resolved_run_id": ac.get("resolved_run_id"),
        "tests": test_rows,
        "files": file_rows,
        # Kept for the metrics dict's traceability_summary counts.
        "status": "covered" if test_rows else "untested",
    }


def _ac_file_rows(ac: dict[str, Any], owner: str | None, repo: str | None, commit_sha: str | None) -> list[dict[str, Any]]:
    """The files attributed to the criterion, each linked to GitHub at `commit_sha` when it can be."""
    return [
        {
            "path": f["path"],
            "change_kind": f.get("change_kind", "modified"),
            "url": _github_file_url(owner, repo, commit_sha, f["path"]),
        }
        for f in (ac.get("files") or [])
        if f.get("path")
    ]


async def _build_traceability_matrix(
    provider: Any, thread_id: str, entries: list[dict[str, Any]], ac_execution: dict[str, Any] | None
) -> list[dict[str, Any]]:
    """The traceability rows for the ledger's acceptance criteria, linked to GitHub at the current commit when
    the session's owner and repo are known; [] when the ledger has no criteria. A failed session lookup only
    drops the links."""
    if not any(e.get("kind") == "acceptance_criterion" for e in entries):
        return []
    session_row: dict[str, Any] | None = None
    try:
        from . import session_store

        session_row = await session_store.get_session(thread_id)
    except Exception:  # noqa: BLE001 -- a session-lookup failure must not block the whole matrix
        logger.warning("traceability matrix: could not look up session for thread_id=%s", thread_id, exc_info=True)
    owner = (session_row or {}).get("owner")
    repo = (session_row or {}).get("repo")
    sha_result = await provider.exec_in_sandbox(thread_id, "git rev-parse HEAD 2>/dev/null || true", runs_as="platform")
    commit_sha = (sha_result.stdout or "").strip() or None
    return _traceability_rows(entries, ac_execution, owner, repo, commit_sha)


def _render_traceability_matrix(rows: list[dict[str, Any]], ac_resolution: dict[str, Any]) -> str:
    """The traceability matrix as markdown: the AC resolution score, then one row per criterion with its tests
    and status."""
    lines = [
        "# Acceptance Criteria Traceability Matrix",
        "",
        "Auto-generated by ai-dev-workflow's metrics-report metrics node -- do not hand-edit.",
        "",
        f"**AC Resolution: {ac_resolution['score']}%** ({ac_resolution['resolved']} of {ac_resolution['total']} "
        f"resolved; {ac_resolution['deferred_excluded']} deferred-and-never-coded excluded"
        + (
            f"; {ac_resolution['deferred_after_coding']} deferred AFTER coding, still counted unresolved"
            if ac_resolution["deferred_after_coding"]
            else ""
        )
        + ")",
        "",
        "| AC | US | Plan Items | UI | Infra | Change | Deferred | Resolved By | Tests | Files |",
        "|---|---|---|---|---|---|---|---|---|---|",
    ]
    lines.extend(_matrix_line(row) for row in rows)
    return "\n".join(lines) + "\n"


def _matrix_cells(row: dict[str, Any]) -> tuple[str, str, str]:
    """A matrix row's plan-items, tests and files cells ("-" when empty)."""
    plan_cell = "<br>".join(f"{p['id']}: {p['description'][:40]}" for p in row["plan_items"]) or "-"
    tests_cell = "<br>".join(
        f"{t['test_name']} ({t['kind']}, ui={'y' if t['ui_relevant'] else 'n'}, "
        f"[{t['categories']}], {t['evidence']})"
        for t in row["tests"]
    ) or "-"
    files_cell = "<br>".join(
        f"[{f['path']}]({f['url']})" if f["url"] else f"{f['path']}" for f in row["files"]
    ) or "-"
    return plan_cell, tests_cell, files_cell


def _matrix_line(row: dict[str, Any]) -> str:
    """One criterion's markdown table line in the traceability matrix."""
    plan_cell, tests_cell, files_cell = _matrix_cells(row)
    return (
        f"| {row['ac_id']}: {row['description'][:50]} | {row['us_id']}: {row['us_title'][:30]} | "
        f"{plan_cell} | {'yes' if row['ui_related'] else 'no'} | "
        f"{'yes' if row['infrastructure_related'] else 'no'} | {row['change']} ({row['change_date'] or '-'}) | "
        f"{'yes' if row['is_deferred'] else 'no'} | {row['resolved_run_id'] or '-'} | {tests_cell} | {files_cell} |"
    )


async def _sum_token_usage(provider: Any, thread_id: str) -> dict[str, Any]:
    """Total input and output tokens and cost from the run ledger, overall and by stage; zeros when the ledger
    is missing, skipping unparseable lines."""
    raw = await repo_files.read_repo_file(provider, thread_id, repo_files.LEDGER_PATH)
    totals = {"total_input_tokens": 0, "total_output_tokens": 0, "total_cost": 0.0, "by_stage": {}}
    if raw is None:
        return totals
    for line in raw.splitlines():
        try:
            entry = json.loads(line)
        except json.JSONDecodeError:
            continue
        usage = entry.get("token_usage")
        if not usage:
            continue
        stage = entry.get("stage", "unknown")
        by_stage = totals["by_stage"].setdefault(stage, {"input_tokens": 0, "output_tokens": 0, "cost": 0.0})
        for key, total_key in (("input_tokens", "total_input_tokens"), ("output_tokens", "total_output_tokens")):
            value = usage.get(key) or 0
            totals[total_key] += value
            by_stage[key] += value
        cost = usage.get("cost") or 0.0
        totals["total_cost"] += cost
        by_stage["cost"] += cost
    return totals


def make_metrics_route_after_compute():
    """retry: one more measurement -- an infrastructure retry, never a redraft -- when a scanner
    came back degraded on the run's FIRST measurement (a tool flake; never inside a report fix lap,
    which has its own budget), or when the measurement was void in any lap (Auth Phase 3a, R9: the
    tree moved under it, unbound_reason), within the lap's attempt budget. Never on a deterministic
    failure, which a re-scan cannot change, nor after a terminal failure. gate: everything else
    goes to report_gate, which judges every outcome (spec §6.2(1)) and refuses a void one."""

    def route(state: dict[str, Any]) -> str:
        """retry for an infrastructure re-measure (a degraded scanner on the first lap, or a void measurement in
        any lap) within the attempt budget and with no terminal failure; gate otherwise."""
        gate = (state.get("repo_scan") or {}).get("metrics_gate") or {}
        flake = bool(gate.get("degraded")) and gate.get("lap") == 0
        if (
            (flake or gate.get("voided"))
            and int(gate.get("attempt") or 0) < _METRICS_GATE_MAX_ATTEMPTS
            and not state.get("run_failure")
        ):
            return "retry"
        return "gate"

    return route


async def unbound_reason(
    provider: Any, thread_id: str, sha: str | None, *, platform_paths: frozenset[str] = frozenset()
) -> str | None:
    """Auth Phase 3a, R9 (spec T5, "verification is bound to the commit"), for a measurement that can
    lead to merge-ready: after a blocking agent sweep (R6), None when the tree still holds exactly
    the measured commit's work -- no work path committed since `sha`, none changed or new in the tree
    (git_ops.moved_since; the bookkeeping folder, where the platform's own writes land, excluded) -- else
    why the measurement of `sha` is void. A sweep or git that fails voids it too: a tree nobody could
    check is never "unchanged". Never raises (but a cancellation propagates).

    `platform_paths`: EXACT paths the platform itself writes after the measurement (exit finalize
    passes R156's exit_nodes._after_verdict_paths -- APPROVALS.md, CHANGELOG.md, the traceability
    matrix, ...), never a folder or suffix rule. Observed live (Auth Phase 3a acceptance, thread
    5e879fdc): the metrics-exit approval's signed APPROVALS.md row voided a 14/14 run at finalize."""
    try:
        await agent_sweep.sweep(provider, thread_id)
        if not sha:
            return "the measured commit is unknown"
        moved = [p for p in await git_ops.moved_since(provider, thread_id, sha) if p not in platform_paths]
    except RuntimeError as exc:
        return f"the tree could not be checked against the measured commit {str(sha)[:12]}: {exc}"
    if not moved:
        return None
    more = f" and {len(moved) - 5} more" if len(moved) > 5 else ""
    return f"the tree changed during the measurement of {sha[:12]}: {', '.join(moved[:5])}{more}"


def _health_comparable(latest: dict[str, Any] | None, prior: dict[str, Any] | None) -> bool:
    """Two health scores are the SAME formula only when they weighed the same measured subscore
    set (weights_used), were produced by the same score version (a v2 baseline against a v3
    latest is a formula change, not a regression), and saw the same security-tool coverage (the
    v3 multiplier means a semgrep flake between two scans is a x0.89 drop on identical weights --
    without this clause that flake blocks the regression gate). Pure; self-checked in _demo."""
    latest, prior = latest or {}, prior or {}
    return (
        latest.get("health_weights_used") == prior.get("health_weights_used")
        and latest.get("health_score_version") == prior.get("health_score_version")
        and latest.get("health_coverage_fraction") == prior.get("health_coverage_fraction")
    )


async def collect_live_refresh(state: dict[str, Any], thread_id: str) -> dict[str, Any] | None:
    """Non-blocking pickup of a finished background refresh scan (kicked by git_ops.commit_all
    after every code-writing commit): merges the fresher summary into repo_scan.latest_summary and
    re-sums the token ledger into token_usage_running, so the metrics bar tracks code churn and
    spend live. Display-only -- the gates' own scans remain the authority, and a refresh landing
    after a gate's scan may briefly show a summary one commit older (the next writer corrects it)."""
    report = repo_scan.pop_finished_refresh(thread_id)
    if report is None or sandbox_registry.get(thread_id) is None:
        return None
    provider = get_sandbox_provider()
    prior_summary = ((state.get("repo_scan") or {}).get("latest_summary")
                     or (state.get("repo_scan") or {}).get("baseline_summary"))
    summary = repo_scan.merge_measures(
        prior_summary, repo_scan.with_code_health(report.to_dashboard_dict()["summary"], report), "full"
    )
    # A refresh scan measures a SMALLER subscore set than the gate scans (no coverage merge, no
    # lighthouse, no eval, no outdated), so its score is not directly comparable to what sat on
    # the strip before it. Stamp comparability against the summary being replaced so the ring can
    # caveat the delta instead of showing an uncaveated jump.
    summary["health_score_comparable"] = _health_comparable(summary, prior_summary)
    prior_repo_scan = dict(state.get("repo_scan") or {})
    prior_repo_scan.update(
        latest_summary=summary,
        latest_duplication_percent=(report.metrics.get("duplication") or {}).get("percent"),
    )
    totals = await _sum_token_usage(provider, thread_id)
    measures = summary.get("measures", {})
    logger.info(
        "repo_scan: background refresh landed thread_id=%s health_score=%s duplication_percent=%s "
        "mean_ccn=%s coverage_line_rate=%s gating_count=%s cost=$%.2f",
        thread_id, summary.get("health_score"), measures.get("duplication_percent"),
        measures.get("mean_ccn"), measures.get("coverage_line_rate"), summary.get("gating_count"),
        totals["total_cost"],
    )
    return {
        "repo_scan": prior_repo_scan,
        "token_usage_running": {
            "input_tokens": totals["total_input_tokens"],
            "output_tokens": totals["total_output_tokens"],
            "cost": totals["total_cost"],
        },
    }


def _known_gap_finding_keys(known_gaps: list[str], findings: Any) -> frozenset[str]:
    """Pure half (self-checked below): which of `findings`' own finding_keys the current ticket's
    approved remediation already explained in `known_gaps`. Reuses
    gates/remediation_gate.accounted_for's own id-matching rule -- the SAME test remediation's own
    gate applies to a still-gating finding -- rather than a second, possibly-diverging way to read
    a known_gaps string. `finding.get("id")` in a dashboard dict IS `finding.finding_key` (see
    `_dashboard_finding`), so this is the same stable id either shape of finding carries."""
    if not known_gaps:
        return frozenset()
    return frozenset(f.finding_key for f in findings if accounted_for(f.finding_key, known_gaps, rule_id=f.rule_id))


_SHORTSTAT_RE = re.compile(r"(\d+) files? changed(?:, (\d+) insertions?\(\+\))?(?:, (\d+) deletions?\(-\))?")


def _parse_change(stdout: str) -> dict[str, int]:
    """`git diff --shortstat` line + `git rev-list --count` line -> the report's Change numbers.
    Pure. An empty diff is zeros, never None: "changed nothing" is a measured fact."""
    match = _SHORTSTAT_RE.search(stdout or "")
    counts = [line.strip() for line in (stdout or "").splitlines() if line.strip().isdigit()]
    return {
        "files": int(match.group(1)) if match else 0,
        "additions": int(match.group(2) or 0) if match else 0,
        "deletions": int(match.group(3) or 0) if match else 0,
        "commits": int(counts[-1]) if counts else 0,
    }


async def _change_summary(provider: Any, thread_id: str, base: str | None) -> dict[str, int] | None:
    """This run's change against its own baseline commit, bookkeeping excluded. None without a base
    or when git fails (not measured -- never a measured "changed nothing")."""
    if not base:
        return None
    rng = shlex.quote(f"{base}..HEAD")
    result = await provider.exec_in_sandbox(
        thread_id,
        f"git diff --shortstat {rng} -- . {shlex.quote(':!.ai-dev-workflow')} && echo && git rev-list --count {rng}",
        runs_as="platform",
    )
    if not result.ok:
        logger.warning("metrics_compute: change summary unmeasured for thread_id=%s: %s", thread_id, result.stderr or result.stdout)
        return None
    return _parse_change(result.stdout or "")


async def _e2e_current(provider: Any, thread_id: str, e2e: dict[str, Any], sha: str | None) -> bool:
    """e2e's verdict -- its Lighthouse scores and auth probe too -- describes the measured commit
    (spec §6.1 "measured commit"). In lap 0 e2e runs before the compliance audit, whose fix pass
    edits code. An e2e that reached no verdict has nothing to go stale. Not code e2e ran:
    bookkeeping, every .gitignore (commit_all appends generated-file entries), the root
    README.md (the README leg's own file, written after e2e every run), the CI workflow start_file_finish renders,
    and the start file's routes and anonymous lists, which start_file_finish writes after e2e every run
    (_same_boot)."""
    if e2e.get("status") not in ("passed", "failed"):
        return True
    commit = e2e.get("commit")
    if not commit or not sha:
        return False
    if commit == sha:
        return True
    # Platform exec, replace objects ignored (R154): this decides whether e2e's auth probe counts for
    # the measured commit, so a planted `git` or a `git replace` must not hide a change since e2e.
    result = await provider.exec_in_sandbox(
        thread_id,
        f"GIT_NO_REPLACE_OBJECTS=1 git diff --name-only {shlex.quote(commit)} {shlex.quote(sha)} -- . "
        + " ".join(shlex.quote(p) for p in (":!.ai-dev-workflow", ":(exclude,glob)**/.gitignore", ":!README.md",
                                            f":!{start_file.WORKFLOW_PATH}")),
        runs_as="platform",
    )
    changed = (result.stdout or "").split()
    return result.ok and (not changed or (changed == [start_file.PATH] and await _same_boot(provider, thread_id, commit, sha)))


async def _same_boot(provider: Any, thread_id: str, before: str, after: str) -> bool:
    """Whether the start file boots the same at both commits: equal but for the routes and anonymous lists
    (start_file_finish's; e2e's route check reads the plan's routes, never the file's). A file that does not parse,
    or a git command that fails, is a change (fail closed)."""
    def boot(raw: str) -> dict[str, Any] | None:
        """The parsed file without the lists start_file_finish writes; None when it does not parse."""
        app = start_file.parse(raw)[0]
        return None if app is None else {k: v for k, v in app.items() if k not in ("routes", "anonymous")}

    shown = [await provider.exec_in_sandbox(
        thread_id, f"GIT_NO_REPLACE_OBJECTS=1 git show {shlex.quote(f'{c}:{start_file.PATH}')}", runs_as="platform",
    ) for c in (before, after)]
    boots = [boot(r.stdout or "") if r.ok else None for r in shown]
    return boots[0] is not None and boots[0] == boots[1]


async def _measure_coverage(
    provider: Any, thread_id: str, state: dict[str, Any], run_id: str,
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Coverage by contract replay on THIS tree, every lap (a fixer's new tests must be able to move
    criterion 3). Promoted onto repo_scan.coverage, the slot the gates use; the caller stamps the
    commit. Returns (coverage, rates)."""
    from .gates import test_coverage_gate

    try:
        line_rate, branch_rate, gaps, reason, _entries = await test_coverage_gate.measure_coverage(
            provider, thread_id, chat_provider=state["provider"], run_id=run_id,
        )
    except Exception:  # noqa: BLE001 -- an unmeasured number reads "not measured", never a crash
        logger.warning("metrics_compute: coverage measurement crashed for thread_id=%s", thread_id, exc_info=True)
        line_rate, branch_rate, gaps, reason = None, None, [], test_coverage_gate.REASON_RUNNER_ERROR
    rates = {"line_rate": line_rate, "branch_rate": branch_rate}
    coverage = {
        **rates,
        # The uncovered files: criterion 3's (and App Health's coverage row's) fixable items.
        "gaps": [{"file": g.file, "line_rate": g.line_rate, "branch_rate": g.branch_rate} for g in gaps],
        **({"reason": reason} if line_rate is None or branch_rate is None else {}),
    }
    return coverage, rates


async def _code_health_section(
    provider: Any, thread_id: str, state: dict[str, Any], session_row: dict[str, Any], sha: str | None,
) -> tuple[dict[str, Any], list[str]]:
    """Code Health: a clean extraction of the measured commit, no installs (spec §5.1). Its gating
    findings are criterion 1's, so the gate and the score can never disagree. Returns (section, degraded)."""
    from . import code_health

    try:
        section = await code_health.compute_code_health(
            provider, thread_id, owner=session_row.get("owner") or "", repo=session_row.get("repo") or "", sha=sha or "",
        )
    except Exception:  # noqa: BLE001 -- fails closed: an absent section is "not measured" at the gate
        logger.warning("metrics_compute: Code Health failed for thread_id=%s", thread_id, exc_info=True)
        section = {}
    if section:
        # A49: this run's inherited bypass findings -- exactly the keys exit criterion 1 exempts --
        # count at report-only weight, so every reader of the section sees the one adjusted number.
        section = code_health.report_only_bypass(section, repo_scan.inherited_bypass_keys(
            state.get("baseline_snapshot"),
            [f["finding_key"] for f in section.get("gating_findings") or [] if repo_scan.is_bypass_rule(f.get("rule_id"))],
        ))
    degraded = sorted(set(section.get("degraded") or [])) if section else ["code_health"]
    return section, degraded


async def _live_tree_scan(
    provider: Any, thread_id: str, state: dict[str, Any], *, browser_outcomes: Any, rates: dict[str, Any], lighthouse: Any,
) -> tuple[Any, dict[str, Any], dict[str, Any] | None, Any]:
    """The live-tree scan: the Eval layer (per-criterion suite runs), the SBOM, and the dashboard and
    delta the app shows. No `outdated` (D1: dependency freshness is dropped).
    Returns (scan, scan_report, delta, delta_summary)."""
    gitleaks_stopwords, gitleaks_allow_paths = await repo_scan.org_gitleaks_allowlist()
    scan = await repo_scan.run_repo_scan(
        provider, thread_id, profile="full", include_eval=True,
        gitleaks_extra_stopwords=gitleaks_stopwords, gitleaks_extra_allow_paths=gitleaks_allow_paths,
        browser_outcomes=browser_outcomes,
    )
    scan = replace(scan, metrics={**scan.metrics, "coverage": rates, **({"lighthouse": lighthouse} if lighthouse else {})})
    scan_report = scan.to_dashboard_dict()
    # known_gaps from checkpointed state (remediation's approved report), never the repo copy.
    remediation = ((state.get("stages") or {}).get("remediation") or {}).get("approved_content") or {}
    known_gaps = [str(g) for g in _presence_values(remediation.get("known_gaps"))]
    scan_report["summary"] = scan.summary(known_gap_ids=_known_gap_finding_keys(known_gaps, scan.findings))
    baseline = await _read_baseline(provider, thread_id)  # display only: the app's delta panel
    scan_report["summary"]["health_score_comparable"] = _health_comparable(
        scan_report["summary"], (baseline or {}).get("summary") or {}
    )
    await repo_files.write_repo_file(provider, thread_id, repo_scan.LATEST_PATH, json.dumps(scan_report, indent=2, default=str) + "\n")
    delta = repo_scan.diff_scans(baseline, scan_report)
    return scan, scan_report, delta, repo_scan.delta_summary(delta)


def _add_changed_files(changes_by_ac: dict[str, list[dict[str, str]]], ac_ids: Any, changed_files: Any) -> None:
    """Record every changed file under every related AC id (file-to-AC attribution)."""
    for ac_id in ac_ids or []:
        for cf in changed_files or []:
            changes_by_ac.setdefault(ac_id, []).append({"path": cf.get("path", ""), "change_kind": cf.get("change_kind", "modified")})


async def _attribute_changed_files(
    provider: Any, thread_id: str, ledger_entries: list[dict[str, Any]], run_id: str, now_iso: str,
) -> list[str]:
    """File-to-AC attribution only, from minimal-code-to-green's approved changed files and the
    e2e-fix laps' attribution log. Returns the ledger path when the ledger changed and was saved."""
    changes_by_ac: dict[str, list[dict[str, str]]] = {}
    mctg_raw = await repo_files.read_repo_file(provider, thread_id, workflow_persistence.MINIMAL_CODE_TO_GREEN_APPROVED_PATH)
    if mctg_raw:
        try:
            mctg_content = json.loads(mctg_raw)
        except json.JSONDecodeError:
            mctg_content = {}
        for cf in mctg_content.get("changed_files") or []:
            _add_changed_files(changes_by_ac, cf.get("related_ac_ids"), [cf])
    e2e_fix_raw = await repo_files.read_repo_file(provider, thread_id, workflow_persistence.E2E_FIX_FILE_ATTRIBUTION_PATH)
    for line in (e2e_fix_raw or "").splitlines():
        if not line.strip():
            continue
        try:
            fix_lap = json.loads(line)
        except json.JSONDecodeError:
            continue
        _add_changed_files(changes_by_ac, fix_lap.get("related_ac_ids"), fix_lap.get("changed_files"))
    if changes_by_ac and spec_ledger.append_files(ledger_entries, changes_by_ac, run_id, now_iso):
        await spec_ledger.save_ledger(provider, thread_id, ledger_entries)
        return [spec_ledger.LEDGER_PATH]
    return []


def _complexity_multiplier(mean_ccn: Any) -> float:
    """Bucket i holds a mean CCN below ceiling i; the last multiplier has no ceiling (T2's settings)."""
    return next(
        (
            mult
            for ceiling, mult in zip(
                (*workflow_config.AIDW_COMPLEXITY_HOUR_CCN_CEILINGS, float("inf")),
                workflow_config.AIDW_COMPLEXITY_HOUR_MULTIPLIERS,
            )
            if (mean_ccn or 0) < ceiling
        ),
        1.0,
    )


async def _sign_in_comparison(
    provider: Any, thread_id: str, app_auth: dict[str, Any], session_row: dict[str, Any], sha: str | None,
) -> tuple[list[str] | None, dict[str, Any]]:
    """R53 as amended by R106/R133/R144/R150/R151 (exit criterion 0): under preserve or off -- the
    platform enforces nothing in either -- the measured commit is compared off the sandbox, against
    GitHub (config_inventory.sign_in_changes), with its merge-base with <source_branch> (the reviewed
    default-branch state, so this branch's commits count, a reviewer's included, and nothing on an
    unmerged PR moves it) or, while the measured commit descends from it, with the session's sign-in
    baseline (R135). Under preserve it checks the app's own sign-in files
    (access_policy.sign_in_evidence_files, the list fixer_guard freezes too). Under both, it checks
    every file whose diff strips a sign-in signature line (R151). Nothing in the sandbox's
    agent-writable .git answers it. GitHub must hold the measured commit on the branch the PR merges:
    HEAD is pushed to the session row's work branch here (commit_all pushes only when it made a
    commit), and sign_in_changes requires that branch's head to be `sha` (R150). None when the
    comparison could not be established (criterion 0 fails closed on it); not computed under enforce
    or blocked.
    R135: a repo admin's auth-change acknowledgment settles it: [] with nothing compared. Once
    GitHub's work branch is confirmed at the measured commit (R150), that commit goes back on the
    checkpointed app_auth as the session's sign-in baseline, which _manifest_branch_node carries into
    every later run, so the acknowledged change stays acknowledged for the rest of the session.
    Returns (sign_in_changed, baseline_update)."""
    from . import access_policy, config_inventory

    sign_in_changed: list[str] | None = None
    baseline_update: dict[str, Any] = {}
    if app_auth.get("posture") not in ("preserve", "off"):
        return sign_in_changed, baseline_update
    acked = bool(app_auth.get("auth_change_ack"))
    sign_in_changed = [] if acked else None
    github = {
        "owner": str(session_row.get("owner") or ""), "repo": str(session_row.get("repo") or ""),
        "work_branch": str(session_row.get("work_branch") or ""), "sha": sha or "",
    }
    try:
        if github["work_branch"]:
            # log-and-continue: a failed push leaves the branch elsewhere, so the check below fails
            await git_ops.push_head(provider, thread_id, work_branch=github["work_branch"])
        if acked:
            if await config_inventory.work_branch_at(thread_id, **github):
                baseline_update = {"app_auth": {**app_auth, "sign_in_baseline": sha}}
        else:
            sign_in_changed = await config_inventory.sign_in_changes(
                thread_id, access_policy.sign_in_evidence_files(app_auth), **github,
                source_branch=str(session_row.get("source_branch") or ""), baseline=app_auth.get("sign_in_baseline"),
            )
    except Exception:  # noqa: BLE001 -- an unmeasured comparison blocks (None), never reads "unchanged"
        logger.warning("metrics_compute: sign-in comparison failed for thread_id=%s", thread_id, exc_info=True)
    return sign_in_changed, baseline_update


def _this_lap(evidence: dict[str, Any], e2e_current: bool, run_id: str, lap: Any) -> dict[str, Any] | None:
    """An e2e evidence block only when the e2e is current and the block is stamped with this run AND
    this lap (R50); never an older lap's or tree's."""
    return evidence if e2e_current and (evidence.get("run_id"), evidence.get("lap")) == (run_id, lap) else None


def _measurement_e2e(e2e: dict[str, Any], e2e_current: bool) -> dict[str, Any]:
    """A stale e2e reads "did not reach a verdict" (criterion 6b not measured)."""
    return e2e if e2e_current else {
        **e2e, "status": "stale",
        "skipped_reason": f"e2e ran on commit {str(e2e.get('commit') or 'unknown')[:12]}, and the code changed after it",
    }


def _estimated_hours_saved(productivity: dict[str, Any], delivered: Any, change: Any) -> float | None:
    """Delivery from T6's one rule (the same counts criterion 9 and Framework's Delivery row use);
    None when the run has no requested criteria, its suites were not evaluated (Delivery not
    measured) or its change is unmeasured (never 0 hours)."""
    return (
        round(productivity["raw_hours"] * delivered[0] / delivered[1] * (1.0 - workflow_config.AIDW_REVIEW_OVERHEAD_FRACTION), 1)
        if delivered and delivered[0] is not None and delivered[1] and change is not None else None
    )


def _traceability_summary(traceability_rows: list[dict[str, Any]]) -> dict[str, int]:
    """The metrics dict's traceability_summary counts. Pure."""
    return {
        "total": len(traceability_rows),
        "covered": sum(1 for r in traceability_rows if r["status"] == "covered"),
        "tests_only": sum(1 for r in traceability_rows if r["status"] == "tests_only"),
        "untested": sum(1 for r in traceability_rows if r["status"] == "untested"),
    }


async def _refresh_test_inventory(provider: Any, thread_id: str, state: dict[str, Any]) -> Any:
    """End-of-run refresh of the Tests tab's inventory (unchanged); None when no inventory exists."""
    prior_inventory = state.get("test_inventory") or {}
    if not prior_inventory.get("stage_key"):
        return None
    stage_key = prior_inventory["stage_key"]
    return await test_inventory.build_test_inventory(
        provider, thread_id,
        state.get("run_baseline_commit") or ((state.get("stages") or {}).get(stage_key) or {}).get("baseline_commit"),
        stage_key=stage_key, as_of_label="End of run",
    )


async def _coverage_step_void(provider: Any, thread_id: str, before: str | None, after: str | None) -> str | None:
    """The coverage step may add a coverage tool to the project's dependency files, and the sweep-and-commit
    after it takes that write into the measured commit. Any other path it changed since `before` voids the
    measurement, as the bound check did before that commit: an agent's edit to code or tests never rides
    into the PR inside a measurement. None when HEAD did not move (what stays uncommitted is the bound
    check's) or only dependency files changed. Never raises (but a cancellation propagates)."""
    if after == before:
        return None
    if not before:
        return "the commit before the coverage step is unknown"
    try:
        moved = await git_ops.moved_since(provider, thread_id, before)
    except RuntimeError as exc:
        return f"the coverage step's writes could not be checked against {before[:12]}: {exc}"
    other = [p for p in moved if not tech_stack_detect.is_dependency_file(p)]
    if not other:
        return None
    more = f" and {len(other) - 5} more" if len(other) > 5 else ""
    return f"the coverage step changed more than dependency files since {before[:12]}: {', '.join(other[:5])}{more}"


async def _sweep_and_commit(provider: Any, thread_id: str) -> str | None:
    """Spec §12 "toolchain trust" / T5, Auth Phase 3a R6: the blocking agent sweep before every
    measurement. Every agent process -- a timed-out fixer's CLI, an app server, a test watcher -- is
    killed by uid, after the background scan is awaited and the display refresh cancelled, so none
    writes to the tree while it is committed and measured. A kill that failed voids the measurement
    (R9), like a tree that moved under it (unbound_reason). Then commit first, measure that commit:
    the report names the SHA it measured, and that SHA is what the PR ships (finalize commits
    bookkeeping only). Returns the void reason, or None."""
    voided: str | None = None
    try:
        await agent_sweep.sweep(provider, thread_id)
    except RuntimeError as exc:
        voided = f"the agent sweep before the measurement failed: {exc}"
    try:
        await git_ops.commit_all(provider, thread_id, "ai-dev-workflow: tree under final measurement")
    except RuntimeError:
        logger.warning("metrics_compute: commit failed for thread_id=%s -- measuring HEAD as committed", thread_id, exc_info=True)
    # A per-commit display refresh (the commit above may have just kicked one) writes the same
    # agent-work/ tool outputs the scan below reads: cancel and await it before measuring.
    await repo_scan.cancel_background_refresh(thread_id)
    return voided


def _current_browser_outcomes(e2e: dict[str, Any], e2e_current: bool, run_id: str, lap: Any) -> Any:
    """Browser outcomes only as e2e_run captured them from the path it wrote (spec §6.1 trust rule),
    current and stamped with this run and lap like the auth probe -- never a find over the tree."""
    browser = e2e.get("browser_outcomes") or {}
    browser_current = e2e_current and (browser.get("run_id"), browser.get("lap"), browser.get("commit")) == (run_id, lap, e2e.get("commit"))
    return browser.get("outcomes") if browser_current else None


async def _refreshed_readme(provider: Any, thread_id: str, state: dict[str, Any]) -> dict[str, Any]:
    """The README leg's record, re-checked on THIS tree every lap: a report fix lap may have repaired
    (or broken) the README the README leg wrote, and criterion 12 must see it. Ownership stays the leg's call."""
    readme = dict(((state.get("metrics_report") or {}).get("metrics") or {}).get("readme") or {})
    if readme.get("owned"):
        readme["problems"], readme["advisories"] = await readme_gate.check_readme(provider, thread_id)
    return readme


def _e2e_evidence(e2e: dict[str, Any], e2e_current: bool, run_id: str, lap: Any) -> dict[str, Any]:
    """The measurement's e2e block. A stale e2e reads "did not reach a verdict" (criterion 6b not
    measured), and its probe and Lighthouse scores drop out (7, 8 and App Health's rows not
    measured): never an older tree's."""
    return {
        "e2e": _measurement_e2e(e2e, e2e_current),
        "e2e_current": e2e_current,
        # R50: only a probe stamped with this run AND this lap counts (e2e_nodes stamps it).
        "auth_check": _this_lap(e2e.get("auth_check") or {}, e2e_current, run_id, lap),
        # Criterion 13: this lap's ZAP scan, stamped like the probe (e2e_run writes run_id and lap).
        "zap": _this_lap(e2e.get("zap") or {}, e2e_current, run_id, lap),
        # Plan rev 4 A: this lap's production route check, stamped alike (the report's evidence block).
        "prod_routes": _this_lap(e2e.get("prod_routes") or {}, e2e_current, run_id, lap),
        # Criterion 14: this lap's runtime UI probe, stamped alike.
        "ui_probe": _this_lap(e2e.get("ui_probe") or {}, e2e_current, run_id, lap),
    }


def _delta_reason(delta: Any) -> str | None:
    """Why the display copy has no delta, or None."""
    return None if delta else "no baseline recorded for this repository"


def _measurement_dict(
    *, run_id: str, lap: Any, sha: str | None, coverage: dict[str, Any], scan_report: dict[str, Any],
    section: dict[str, Any], e2e: dict[str, Any], e2e_current: bool, sign_in_changed: list[str] | None,
    session_row: dict[str, Any], lighthouse: Any, change: Any, supply_chain: Any, carried_over_ac_ids: list[str],
    scan: Any, degraded: list[str], manifest_problems: list[str], readme: dict[str, Any],
    productivity: dict[str, Any], voided: str | None, start: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """state["report_measurement"]: everything report_gate judges this lap on. Pure."""
    duplication = (section.get("metrics") or {}).get("duplication") or {}
    return {
        "run_id": run_id,
        "lap": lap,
        "sha": sha,
        "coverage": coverage,
        "ac_execution": scan_report.get("ac_execution"),
        "ac_verification": scan_report.get("ac_verification"),
        "code_health": section,
        **_e2e_evidence(e2e, e2e_current, run_id, lap),
        # Criterion 0's sign-in comparison (R106, R144, R151), and the repo criterion 0's
        # undecided-posture item links to in Settings (R103).
        "sign_in_changed": sign_in_changed,
        "repo": _session_repo(session_row),
        "lighthouse": lighthouse if e2e_current else None,
        "duplication_percent": duplication.get("percent"),
        "duplication_clones": duplication.get("clones") or [],
        "change": change,
        "new_dependencies": (supply_chain or {}).get("added") if supply_chain is not None else None,
        # The ledger as loaded here, before finalize's delivery stamps (finalize passes its own
        # post-stamp list for the run's report; this one serves report_gate's preview and the prompt).
        "carried_over_ac_ids": carried_over_ac_ids,
        # Scan findings recorded instead of gated (an unfixable dev-only vulnerability): report risks.
        "risk_accepted": sorted({r for f in scan.findings if (r := repo_scan.risk_accepted_reason(f))}),
        "degraded_tools": degraded,
        "manifest_problems": manifest_problems,
        # README leg (W7): only a README this leg owns blocks (a human-authored one is advisory).
        "readme_problems": list(readme.get("problems") or []) if readme.get("owned") else [],
        "screenshots": len(e2e.get("screenshots") or []),
        "productivity": productivity,
        # appscan 5C: how the start file differs from its stack sample, and whether this run changed it.
        "start_file": start,
        **({"voided": voided} if voided else {}),
    }


def _session_repo(session_row: dict[str, Any]) -> str | None:
    """`owner/repo` from the session row, or None."""
    return f"{session_row['owner']}/{session_row['repo']}" if session_row.get("owner") and session_row.get("repo") else None


async def _commit_measurement_bookkeeping(
    provider: Any, thread_id: str, *, metrics: dict[str, Any], run_id: str, delta: Any, ledger_row: dict[str, Any],
    ledger_committed_paths: list[str],
) -> None:
    """The display copy (metrics-latest.json + history), the delta, the ledger row, then the
    bookkeeping commit (all under .ai-dev-workflow/): report_gate compares HEAD with `sha` on work paths."""
    from .preflight_nodes import MANIFEST_PATH

    history_path = f".ai-dev-workflow/history/{run_id}-metrics.json"
    await repo_files.write_repo_file(provider, thread_id, history_path, json.dumps(metrics, indent=2, default=str) + "\n")
    await repo_files.write_repo_file(provider, thread_id, METRICS_LATEST_PATH, json.dumps(metrics, indent=2, default=str) + "\n")
    if delta is not None:
        await repo_files.write_repo_file(provider, thread_id, repo_scan.DELTA_PATH, json.dumps(delta, indent=2, default=str) + "\n")
    await repo_files.append_ledger_entry(provider, thread_id, ledger_row)
    await git_ops.commit_paths(
        provider, thread_id,
        [history_path, METRICS_LATEST_PATH, repo_scan.LATEST_PATH, MANIFEST_PATH]
        + ([repo_scan.DELTA_PATH] if delta is not None else [])
        + ledger_committed_paths,
        "ai-dev-workflow: metrics_report measurement",
    )


def _metrics_attempt(prior_repo_scan: dict[str, Any], run_id: Any, lap: Any) -> int:
    """This measurement's attempt number. The retry counter belongs to one lap of one run: a new lap
    measures afresh (spec §6.2(1))."""
    prior_gate = prior_repo_scan.get("metrics_gate") or {}
    same_lap = prior_gate.get("run_id") == run_id and prior_gate.get("lap") == lap
    return (int(prior_gate.get("attempt") or 0) if same_lap else 0) + 1


async def _start_file_measure(provider: Any, thread_id: str, state: dict[str, Any]) -> dict[str, Any] | None:
    """measurement["start_file"] (appscan Step 5C): the approved stack, how appscan.json differs from that stack's
    sample (start_file.differs_from_sample) and whether this run changed it (None without a run baseline or when
    git fails: not measured). None when the repository has no usable start file."""
    app, _why = await start_file.read(provider, thread_id)
    if app is None:
        return None
    stack = _approved_tech_stack(state).get("catalog_stack")
    base = state.get("run_baseline_commit")
    changed = None
    if base:
        # Platform exec, replace objects ignored (R154), as _e2e_current: the PR's review row must not be hidden.
        result = await provider.exec_in_sandbox(
            thread_id, f"GIT_NO_REPLACE_OBJECTS=1 git diff --name-only {shlex.quote(base)} HEAD -- {shlex.quote(start_file.PATH)}",
            runs_as="platform",
        )
        changed = bool((result.stdout or "").strip()) if result.ok else None
    return {"stack": stack, "differs": start_file.differs_from_sample(app, start_file.sample(stack)), "changed": changed}


def _approved_tech_stack(state: dict[str, Any]) -> dict[str, Any]:
    """The approved tech-stack content from state, or {}."""
    return ((state.get("stages") or {}).get("tech-stack") or {}).get("approved_content") or {}


def _productivity_context(scan: Any, change: dict[str, Any] | None) -> dict[str, Any]:
    """The productivity inputs (spec §5.3): added lines, mean CCN, its complexity multiplier and the
    raw hours they come to."""
    mean_ccn = (scan.metrics.get("complexity") or {}).get("mean_ccn")
    complexity_mult = _complexity_multiplier(mean_ccn)
    added_lines = (change or {}).get("additions", 0)
    return {
        "added_lines": added_lines,
        "mean_ccn": mean_ccn,
        "complexity_multiplier": complexity_mult,
        "raw_hours": added_lines * workflow_config.AIDW_HOURS_PER_LOC_BASE * complexity_mult,
    }


async def metrics_compute_node(state: dict[str, Any], config: RunnableConfig) -> dict[str, Any]:
    """The report gate's measurement (spec §6.2(1)). Commits the tree, then measures THAT commit:
    coverage by contract replay (promoted onto state stamped with the commit), Code Health on a
    clean extraction of it (code_health.compute_code_health -- the same section and gating findings
    both report scopes render), and the Eval layer's suite runs. Hands report_gate the results in
    state["report_measurement"]; report_gate reads nothing else that this lap measured. Every
    outcome that reaches the end of the pipeline passes through here, escalations included, so
    the report always describes the final tree."""
    from . import session_store  # local: heavy / import back here
    from .graph import get_app_auth  # lazy: graph imports this module
    from .exit_nodes import _undelivered_ac_ids, complete_manifest  # local: exit_nodes imports this module
    from .report_gate_nodes import report_lap

    thread_id = config["configurable"]["thread_id"]
    run_id = state.get("run_id", "unknown")
    lap = report_lap(state)
    prior_repo_scan = dict(state.get("repo_scan") or {})
    attempt = _metrics_attempt(prior_repo_scan, run_id, lap)
    if sandbox_registry.get(thread_id) is None:
        prior_repo_scan["metrics_gate"] = {"run_id": run_id, "lap": lap, "attempt": attempt, "degraded": []}
        return {
            "metrics_report": {"metrics": {}}, "repo_scan": prior_repo_scan,
            "report_measurement": {"run_id": run_id, "lap": lap, "sha": None, "sandbox_lost": True},
        }

    provider = get_sandbox_provider()
    voided = await _sweep_and_commit(provider, thread_id)
    before = await git_ops.head_commit(provider, thread_id)
    session_row = await session_store.get_session(thread_id) or {}
    # Coverage runs before the measured HEAD is recorded: with no coverage contract yet (a run that
    # stopped before the code stage) its step adds a coverage tool to the project's dependency files,
    # by design (coverage_run prompt). A second sweep-and-commit takes that write into the measured
    # commit, so the bound check below does not void on it (run 1bb11bdc: requirements-dev.txt); any
    # other path the step changed still voids the measurement (_coverage_step_void).
    coverage, rates = await _measure_coverage(provider, thread_id, state, run_id)
    second_void = await _sweep_and_commit(provider, thread_id)
    sha = await git_ops.head_commit(provider, thread_id)
    voided = voided or second_void or await _coverage_step_void(provider, thread_id, before, sha)
    coverage = {**coverage, "commit": sha}
    section, degraded = await _code_health_section(provider, thread_id, state, session_row, sha)

    e2e = dict(state.get("e2e") or {})
    lighthouse = e2e.get("lighthouse")
    # e2e is a measurement too (e2e_nodes stamps the commit it ran on): a stale one is marked so,
    # and report_gate runs e2e again rather than judge criteria 6b/7/8 on an older tree.
    e2e_current = await _e2e_current(provider, thread_id, e2e, sha)

    scan, scan_report, delta, delta_summ = await _live_tree_scan(
        provider, thread_id, state, browser_outcomes=_current_browser_outcomes(e2e, e2e_current, run_id, lap),
        rates=rates, lighthouse=lighthouse,
    )

    # File-to-AC attribution only. Delivery stamps (stamp_delivery) and the committed traceability
    # matrix moved to exit finalize: both must follow the verdict, not precede it (spec §6.2(7)).
    ledger_entries = await spec_ledger.load_ledger(provider, thread_id)
    now_iso = datetime.now(timezone.utc).isoformat(timespec="seconds")
    ledger_committed_paths = await _attribute_changed_files(provider, thread_id, ledger_entries, run_id, now_iso)

    traceability_rows = await _build_traceability_matrix(provider, thread_id, ledger_entries, scan_report.get("ac_execution"))
    supply_chain = await _supply_chain_delta(provider, thread_id)
    change = await _change_summary(provider, thread_id, state.get("run_baseline_commit"))
    start = await _start_file_measure(provider, thread_id, state)
    # Manifest completion (T6's exit_nodes.complete_manifest, moved out of verify_exit_readiness)
    # runs HERE, before the gate judges criterion 12 on it; the tech stack comes from state.
    tech_stack = _approved_tech_stack(state)
    manifest_problems, _completed = await complete_manifest(provider, thread_id, tech_stack)

    # Productivity context (spec §5.3): hours saved = raw_hours x Delivery x (1 - review overhead),
    # Delivery being this lap's delivered/total requested criteria (filled in below, once the
    # measurement it is computed from exists).
    productivity_context = _productivity_context(scan, change)
    readme = await _refreshed_readme(provider, thread_id, state)
    sign_in_changed, baseline_update = await _sign_in_comparison(provider, thread_id, get_app_auth(state), session_row, sha)
    # R9 (T5): the measurement ends here -- every step that runs the agent's code or tools is done,
    # and what follows writes only the bookkeeping folder. HEAD was recorded before it started
    # (`sha`); after a blocking sweep the tree must still be exactly `sha`'s work. Otherwise the
    # measurement is void: it reruns as metrics_compute's own infrastructure retry (the route below),
    # and report_gate never judges a void one. The end sweep runs even when the start sweep failed
    # (never short-circuited): the bookkeeping commit below must not run beside live agent processes.
    end_voided = await unbound_reason(provider, thread_id, sha)
    voided = voided or end_voided
    if voided:
        logger.warning("metrics_compute: the measurement is void for thread_id=%s: %s", thread_id, voided)
    measurement = _measurement_dict(
        run_id=run_id, lap=lap, sha=sha, coverage=coverage, scan_report=scan_report, section=section, e2e=e2e,
        e2e_current=e2e_current, sign_in_changed=sign_in_changed, session_row=session_row, lighthouse=lighthouse,
        change=change, supply_chain=supply_chain, carried_over_ac_ids=_undelivered_ac_ids(ledger_entries), scan=scan,
        degraded=degraded, manifest_problems=manifest_problems, readme=readme,
        productivity=productivity_context,
        voided=voided, start=start,
    )
    # Delivery from T6's one rule (the same counts criterion 9 and Framework's Delivery row use);
    # None when the run has no requested criteria, its suites were not evaluated (Delivery not
    # measured) or its change is unmeasured (never 0 hours).
    delivered = exit_criteria.delivery_counts(exit_criteria.criteria_inputs_from_state(state, measurement))
    productivity = measurement["productivity"]
    productivity["estimated_hours_saved"] = _estimated_hours_saved(productivity, delivered, change)

    # The display copy (metrics-latest.json + history), the app's Quality/Tests/Report panels. The
    # gate never reads it back (spec §6.1 trust rule).
    token_usage_summary = await _sum_token_usage(provider, thread_id)
    metrics = {
        "run_id": run_id,
        "repo_scan_delta_reason": _delta_reason(delta),
        "coverage": coverage,
        "e2e": state.get("e2e"),
        "traceability_summary": _traceability_summary(traceability_rows),
        "token_usage_summary": token_usage_summary,
        "readme": readme or None,
        "app_auth": get_app_auth(state),  # display copy only: never a posture-less dict; nothing gates on it
        "ac_verification": scan_report.get("ac_verification"),
        "ac_execution": scan_report.get("ac_execution"),
        # A ledger-history figure only (spec §5.3): Delivery, computed at the gate, is what scores.
        "ac_resolution": spec_ledger.compute_ac_resolution(ledger_entries),
        "supply_chain": supply_chain,
        "repo_scan_delta": delta,
        "repo_scan": scan_report,
    }
    voided_field = {"voided": voided} if voided else {}
    await _commit_measurement_bookkeeping(
        provider, thread_id, metrics=metrics, run_id=run_id, delta=delta, ledger_committed_paths=ledger_committed_paths,
        ledger_row={"stage": "metrics_report", "node": "metrics", "lap": lap, "attempt": attempt, "commit": sha,
                    "code_health_score": (section.get("category") or {}).get("score"), "degraded": degraded,
                    "finding_count": len(scan.findings), **voided_field},
    )
    prior_repo_scan.update(
        coverage=coverage,
        latest_summary=scan_report["summary"],
        latest_duplication_percent=(scan.metrics.get("duplication") or {}).get("percent"),
        delta_summary=delta_summ,
        metrics_gate={"run_id": run_id, "lap": lap, "attempt": attempt, "degraded": degraded, **voided_field},
    )
    inventory = await _refresh_test_inventory(provider, thread_id, state)
    return {
        "metrics_report": {"metrics": metrics}, "repo_scan": prior_repo_scan, "report_measurement": measurement,
        **({"test_inventory": inventory} if inventory else {}),
        **baseline_update,  # R135: the checkpointed app_auth gains the baseline only on an acknowledged run
    }


_README_MARKER = "<!-- Managed by ai-dev-workflow -->"
_README_MAX_LAPS = 3


FINISH_COMMIT_MESSAGE = "ai-dev-workflow: start file routes and CI workflow"
ROUTES_ONLY_MESSAGE = "ai-dev-workflow: start file routes (CI workflow left out: the push credential may not write workflows)"


async def start_file_finish_node(state: dict[str, Any], config: RunnableConfig) -> dict[str, Any]:
    """appscan 5E, between the compliance audit and the README writer (escalations skip both): the start file gets
    the approved plan's routes and signed-out allowlist, and the repository its CI workflow
    (start_file.WORKFLOW_PATH, from the stack's sample; a workflow without ratifyr's marker line is a person's and
    stays as written), in one commit before the final measurement. Never raises: neither decides a verdict."""
    thread_id = config["configurable"]["thread_id"]
    if sandbox_registry.get(thread_id) is None:
        return {}
    provider = get_sandbox_provider()
    try:
        await _commit_finish(provider, thread_id, await _finish_start_file(provider, thread_id, state))
    except Exception:  # noqa: BLE001 -- the routes and the workflow never decide a verdict
        logger.warning("start_file_finish: the routes or the CI workflow were not written for thread_id=%s", thread_id, exc_info=True)
    return {}


def _pushed(thread_id: str) -> bool:
    return (git_ops.get_last_push(thread_id) or {}).get("ok") is True


async def _commit_finish(provider: Any, thread_id: str, paths: list[str]) -> None:
    """Commits start_file_finish_node's files. GitHub refuses a push that writes .github/workflows unless the
    credential may write workflows (a token's `workflow` scope; a GitHub App installation that accepted
    "Workflows: Read and write"), and a refused commit would ride along with, and fail, every later push of the run.
    So when the push before this commit worked and this one did not, the workflow was the cause: the commit (never
    pushed) is undone, the workflow left as it was, and the routes committed alone. When the earlier push failed too,
    the remote is the problem and the commit stays for a later push."""
    # ponytail: a transient push failure right here also drops the workflow (logged); push_head already retries DNS.
    before = await git_ops.head_commit(provider, thread_id) if start_file.WORKFLOW_PATH in paths and _pushed(thread_id) else None
    await git_ops.commit_paths(provider, thread_id, paths, FINISH_COMMIT_MESSAGE)
    if not before or _pushed(thread_id):
        return
    if not await git_ops.drop_head_commit(provider, thread_id, before, start_file.WORKFLOW_PATH):
        logger.warning("start_file_finish: the push failed and the commit could not be undone for thread_id=%s", thread_id)
        return
    logger.warning("start_file_finish: the push credential may not write %s, so the CI workflow was left out (thread_id=%s); "
                   "give it workflow permission (GitHub App: Workflows: Read and write) and run again to add it",
                   start_file.WORKFLOW_PATH, thread_id)
    await git_ops.commit_paths(provider, thread_id, [p for p in paths if p != start_file.WORKFLOW_PATH], ROUTES_ONLY_MESSAGE)


async def _finish_start_file(provider: Any, thread_id: str, state: dict[str, Any]) -> list[str]:
    """Writes start_file_finish_node's files; returns the paths it wrote ([] when the repository has no usable
    start file: the workflow launches the app from it). The start file gets the plan's routes (_routed) and the
    config names the platform's sign-in setup gave the e2e boot, as placeholders (start_file.with_platform_config):
    CI has no such setup, and without them an app that reads them at startup never serves a page there."""
    from . import session_store  # local: heavy / import back here

    app, _why = await start_file.read(provider, thread_id)
    if app is None:
        return []
    finished = start_file.with_platform_config(_routed(state, app), _platform_config(state))
    paths = []
    if finished != app:
        await start_file.save(provider, thread_id, finished)
        paths.append(start_file.PATH)
    stack = (((state.get("stages") or {}).get("tech-stack") or {}).get("approved_content") or {}).get("catalog_stack")
    row = await session_store.get_session(thread_id) or {}
    text = start_file.render_workflow(stack, finished, str(row.get("source_branch") or "main"), await _person_config_names(thread_id, row))
    existing = await repo_files.read_repo_file(provider, thread_id, start_file.WORKFLOW_PATH)
    if text and existing is not None and not start_file.managed(existing):
        logger.info("start_file_finish: %s is a person's workflow, left as written (thread_id=%s)", start_file.WORKFLOW_PATH, thread_id)
    elif text and text != existing:
        await repo_files.write_repo_file(provider, thread_id, start_file.WORKFLOW_PATH, text)
        paths.append(start_file.WORKFLOW_PATH)
    return paths


def _platform_config(state: dict[str, Any]) -> list[str]:
    """The config names the platform's sign-in setup gave the last e2e boot (e2e's platform_config). Pure."""
    return [str(n) for n in (state.get("e2e") or {}).get("platform_config") or []]


def _routed(state: dict[str, Any], app: dict[str, Any]) -> dict[str, Any]:
    """The start file with the approved plan's access rules as its routes and the signed-out allowlist as its
    anonymous list (app_scan.start_file_lists). A plan without rules changes nothing. Pure."""
    from . import app_scan
    from .graph import get_app_auth  # lazy: graph imports this module

    rules = (((state.get("stages") or {}).get("plan") or {}).get("approved_content") or {}).get("access_rules")
    if not isinstance(rules, list):
        return app
    return start_file.with_routes(app, *app_scan.start_file_lists(rules, get_app_auth(state).get("anonymous_routes")))


async def _person_config_names(thread_id: str, row: dict[str, Any]) -> set[str]:
    """The env names a person added or set in the repository's config list in ratifyr: the only names the CI
    workflow takes repository secrets for (start_file.render_workflow). Unreadable: none (fail closed)."""
    from . import config_names, repo_test_config

    try:
        entries = await repo_test_config.get_config(str(row.get("owner") or ""), str(row.get("repo") or ""))
    except Exception:  # noqa: BLE001 -- unreadable: no secret is passed, the workflow names them for a person
        logger.warning("start_file_finish: the config list is unreadable for thread_id=%s", thread_id, exc_info=True)
        return set()
    return {config_names.config_key_to_env(e["key"]) for e in entries if e.get("source") == "user" or e.get("updated_by")}


async def readme_write_node(state: dict[str, Any], config: RunnableConfig) -> dict[str, Any]:
    """The README leg of metrics-exit (W7): an LLM writes/updates the repo's README.md per
    standard-readme, checked by gates/readme_gate between laps, committed BEFORE metrics_compute
    so the final scan (gitleaks included) covers the finished tree, README and all.

    Failure containment is the point of this node's shape:
      * every LLM error degrades to a recorded problem -- this node sits before the final scan,
        the exit report, manifest completion and session close, and a README polish step must
        never brick any of those (e2e_nodes.e2e_fix_node documents the 50-minute run one
        unhandled timeout killed).
      * each lap uses a FRESH session role (readme-{run_id}-{lap}) -- reusing one session across
        laps poisoned e2e's fix loop with 'already addressed' answers (e2e_nodes.py:1473).
      * brownfield: a human-authored README (exists, non-empty, no pipeline marker, repo wasn't
        greenfield this run) is LEFT ALONE -- hard problems are then advisory-only, because
        blocking a merge over a doc the ticket never mentioned is not this pipeline's call.
    """
    thread_id = config["configurable"]["thread_id"]
    metrics_report = dict(state.get("metrics_report") or {"metrics": {}})
    metrics = dict(metrics_report.get("metrics") or {})
    if sandbox_registry.get(thread_id) is None:
        return {"metrics_report": metrics_report}
    provider = get_sandbox_provider()
    run_id = state.get("run_id", "unknown")

    existing = await repo_files.read_repo_file(provider, thread_id, "README.md")
    # Ownership: absent/empty, pipeline-marked, or a stub of <= 3 lines (the scaffold path's
    # unmarked one-liner, GitHub's "# repo-name" auto-README, and their kin -- observed live:
    # "# empty_sample_repo\nempty sample repo"). NOT gated on is_greenfield: that signal reads
    # the CURRENT app scan, which flips false the moment a resume re-scans a tree the run itself
    # already filled with code -- exactly when this leg runs (observed live: run ff4f80ce's
    # 2-line stub was skipped as "human-authored" after its fourth resume). A real hand-written
    # README worth preserving is longer than 3 lines; one that isn't has no content to lose.
    if not _readme_owned(existing):
        _hard, advisories = readme_gate.readme_problems(existing), readme_gate.readme_advisories(existing)
        metrics["readme"] = {
            "owned": False, "problems": [],  # human-authored: never blocking
            "advisories": _hard + advisories,
            "note": "human-authored README left untouched (no pipeline marker, brownfield)",
        }
        metrics_report["metrics"] = metrics
        logger.info("readme_write: human-authored README left untouched for thread_id=%s", thread_id)
        return {"metrics_report": metrics_report}

    system_prompt, human_template = load_prompt_pair("readme_draft")
    # The README writer may write README.md only: the CI workflows and the start file stay as they were (appscan 5C).
    frozen = await fixer_guard.freeze(provider, thread_id)
    problems: list[str] = []
    advisories: list[str] = []
    infra_errors: list[str] = []
    last_usage: dict[str, Any] | None = None
    try:
        for lap in range(1, _README_MAX_LAPS + 1):
            model = get_chat_model_for_thread(
                thread_id,
                "readme",
                lap_role("draft", run_id, lap),
                provider=state["provider"],
                run_id=run_id,
                model_name=model_config.get_model_name("readme", "draft", state["provider"]),
                sandbox=sandbox_registry.get(thread_id),
                agent_mode="autopilot",
                # A README writer needs to read the repo and write ONE file -- no bash, no skills.
                available_tools=["builtin:view", "builtin:grep", "builtin:glob", "builtin:edit", "builtin:create", "builtin:apply_patch"],
            )
            try:
                await model.ainvoke(
                    [SystemMessage(content=system_prompt),
                     HumanMessage(content=render_prompt(human_template, blocking_feedback=_readme_feedback(problems, advisories)))],
                    config={"metadata": {"emit-messages": False}},
                )
            except (TimeoutError, RuntimeError) as exc:
                # An infra failure is a LOST LAP, never a merge blocker: it must not land in
                # `problems` (exit turns those into deterministic blockers) and must not eat the
                # remaining laps -- e2e_fix documents the 50-minute run one unhandled timeout killed.
                infra_errors.append(f"lap {lap}: {type(exc).__name__}: {exc}")
                logger.warning("readme_write: lap %d failed for thread_id=%s -- degrading, never raising", lap, thread_id, exc_info=True)
                continue
            finally:
                # Every lap's model is new; sum them (failed laps spent tokens too).
                last_usage = merge_usage(last_usage, model._last_usage)  # noqa: SLF001 -- same access every LLM node uses
            problems, advisories = await readme_gate.check_readme(provider, thread_id)
            if not problems:
                break
            logger.info("readme_write: lap %d left %d hard problem(s) for thread_id=%s", lap, len(problems), thread_id)
    finally:
        await fixer_guard.thaw(provider, thread_id, frozen, stage="readme")
    metrics["readme"] = {
        "owned": True, "problems": problems, "advisories": advisories,
        **({"infra_errors": infra_errors} if infra_errors else {}),
    }
    metrics_report["metrics"] = metrics
    await _finalize_readme(provider, thread_id, problems, advisories, infra_errors, last_usage)
    return {"metrics_report": metrics_report}


def _readme_owned(existing: str | None) -> bool:
    """Whether the pipeline owns the README: absent/empty, pipeline-marked, or a stub of <= 3 lines."""
    stripped = (existing or "").strip()
    return (
        not stripped
        or _README_MARKER in stripped
        or len(stripped.splitlines()) <= 3
    )


_BADGES_MARKER = "<!-- codescan badges -->"


def _with_badge_line(readme: str, line: str) -> str:
    """The README with `line` (the codescan badges) right under its `# ` title, in place of an earlier badge
    line, with a blank line on each side. Unchanged without an ATX title: readme_gate reports that one."""
    lines = [kept for kept in readme.splitlines() if _BADGES_MARKER not in kept]
    title = next((i for i, kept in enumerate(lines) if kept.startswith("# ")), None)
    if title is None:
        return readme
    rest = lines[title + 1:]
    while rest and not rest[0].strip():
        rest.pop(0)
    return "\n".join([*lines[:title + 1], "", f"{line} {_BADGES_MARKER}", *([""] + rest if rest else [])]) + "\n"


def _readme_feedback(problems: list[str], advisories: list[str]) -> str:
    """The previous lap's hard problems and advisories as the next lap's feedback ("" on the first lap)."""
    feedback_parts = []
    if problems:
        feedback_parts.append(
            "A deterministic structure check rejected your previous README with these problems -- fix them:\n"
            + "\n".join(f"- {p}" for p in problems)
        )
    if advisories:
        feedback_parts.append(
            "Non-blocking polish worth fixing while you are in the file:\n"
            + "\n".join(f"- {a}" for a in advisories)
        )
    return "\n\n".join(feedback_parts)


async def _finalize_readme(
    provider: Any, thread_id: str, problems: list[str], advisories: list[str], infra_errors: list[str],
    last_usage: dict[str, Any] | None,
) -> None:
    """Puts the codescan badge line under the title, stamps the ownership marker, records the ledger entry
    and commits the README. Best-effort."""
    from . import code_health, session_store

    # Tail is best-effort for the same reason the loop is: this node sits before the final scan,
    # the exit report, manifest completion and session close -- README polish never bricks those.
    try:
        raw = await repo_files.read_repo_file(provider, thread_id, "README.md")
        text = raw
        # The badges the repository's CI writes on main (code_health.badge_line): the line names only their
        # URLs, so it is right before anything is measured.
        try:
            session_row = await session_store.get_session(thread_id) or {}
        except Exception:  # noqa: BLE001 -- a failed session lookup only drops the badge line
            logger.warning("readme_write: could not look up session for thread_id=%s", thread_id, exc_info=True)
            session_row = {}
        owner, repo = (str(session_row.get(k) or "") for k in ("owner", "repo"))
        if text and owner and repo:
            # The app's badges only when the CI start_file_finish wrote (or a person's) scans the running app.
            workflow = await repo_files.read_repo_file(provider, thread_id, start_file.WORKFLOW_PATH)
            text = _with_badge_line(text, code_health.badge_line(owner, repo, app=start_file.launches_app(workflow)))
        # Stamp the ownership marker (idempotent) so later tickets know this README is ours.
        if text and _README_MARKER not in text:
            text = text.rstrip("\n") + f"\n\n{_README_MARKER}\n"
        if text and text != raw:
            await repo_files.write_repo_file(provider, thread_id, "README.md", text)
        await repo_files.append_ledger_entry(
            provider, thread_id,
            {"stage": "metrics_report", "node": "readme_write", "problems": problems,
             "advisories": advisories, "infra_errors": infra_errors,
             **({"token_usage": last_usage} if last_usage else {})},
        )
        await git_ops.commit_all(provider, thread_id, "ai-dev-workflow: readme")
    except (TimeoutError, RuntimeError) as exc:
        logger.warning("readme_write: finalization failed for thread_id=%s (%s) -- continuing into metrics", thread_id, exc)


def _demo() -> None:
    """Self-check for the pure traceability matrix build -- sourced entirely from ledger fields
    (test_ids/files/test_plan/plan_step_ids), not a grep-based text-search heuristic."""
    us = {"id": "US-0001", "kind": "user_story", "status": "active", "title": "Sign in"}
    plan_step = {"id": "PS-1", "kind": "plan_step", "status": "active", "description": "Build the form.", "step_kind": "feature"}
    ac = {
        "id": "US-0001.1", "kind": "acceptance_criterion", "status": "active", "parent_us_id": "US-0001",
        "description": "d", "ui_related": True, "plan_step_ids": ["PS-1"], "test_ids": ["[US-0001.1] works"],
        "test_plan": {"ui_relevant": True, "categories": ["happy_path"], "per_test_kind": {"[US-0001.1] works": "unit"}},
        "files": [{"path": "src/a.py", "change_kind": "created", "run_id": "run-1", "date": "2026-01-01"}],
        "first_seen_at": "2026-01-01", "last_revised_at": "2026-01-01",
    }
    ac_execution = {"per_ac": {"US-0001.1": {"status": "pass", "flaky": False}}}
    rows = _traceability_rows([us, plan_step, ac], ac_execution, "acme", "widget", "abc123")
    assert rows[0]["status"] == "covered" and rows[0]["us_title"] == "Sign in"
    assert rows[0]["plan_items"] == [{"id": "PS-1", "description": "Build the form."}]
    assert rows[0]["infrastructure_related"] is False and rows[0]["ui_related"] is True
    assert rows[0]["change"] == "new" and rows[0]["is_deferred"] is False
    assert rows[0]["tests"][0]["kind"] == "unit" and rows[0]["tests"][0]["evidence"] == "solidly verified"
    assert rows[0]["files"][0]["url"] == "https://github.com/acme/widget/blob/abc123/src/a.py"

    # No test_ids at all -> untested (kept in the summary shape for the frontend).
    untested_ac = {**ac, "id": "US-0001.2", "test_ids": [], "files": []}
    rows2 = _traceability_rows([us, untested_ac], None, None, None, None)
    assert rows2[0]["status"] == "untested" and rows2[0]["files"][0:] == []
    assert rows2[0]["files"] == [] and _github_file_url(None, None, None, "x") is None

    # Greenfield-run fix: an AC with no persisted test_ids yet reads "covered" the moment THIS run's
    # measured eval attributes passing tests to it -- the live metric no longer lags the stamp
    # exit-finalize writes to the ledger afterward (run bd128188 showed 0/24 despite every AC passing).
    fresh_ac = {**ac, "id": "US-0001.3", "test_ids": []}
    fresh_exec = {"per_ac": {"US-0001.3": {"status": "pass", "flaky": False, "test_names": ["[US-0001.3] works"]}}}
    fresh = _traceability_rows([us, fresh_ac], fresh_exec, None, None, None)[0]
    assert fresh["status"] == "covered" and [t["test_name"] for t in fresh["tests"]] == ["[US-0001.3] works"], fresh
    # A FAILING AC's attributed tests are NOT counted as covered (matches stamp_delivery: test_ids on
    # a pass only), so a run with failing criteria never over-reports its traceability.
    fail_exec = {"per_ac": {"US-0001.3": {"status": "fail", "test_names": ["[US-0001.3] works"]}}}
    assert _traceability_rows([us, fresh_ac], fail_exec, None, None, None)[0]["status"] == "untested"
    # Idempotent at exit-finalize: once the ledger carries test_ids, unioning the same measured names
    # does not duplicate a test row.
    stamped_ac = {**fresh_ac, "test_ids": ["[US-0001.3] works"]}
    assert [t["test_name"] for t in _traceability_rows([us, stamped_ac], fresh_exec, None, None, None)[0]["tests"]] == ["[US-0001.3] works"]

    # A deferred AC never coded is excluded from ac_resolution's denominator; one deferred AFTER
    # coding still counts as unresolved (anti-gaming fix, spec_ledger.compute_ac_resolution).
    pristine_deferred = {**ac, "id": "US-0002.1", "status": "deferred"}
    gamed_deferred = {**ac, "id": "US-0002.2", "status": "deferred", "coded_run_id": "run-1", "resolved_at": None}
    resolved = {**ac, "id": "US-0002.3", "resolved_at": "2026-01-02"}
    resolution = spec_ledger.compute_ac_resolution([us, pristine_deferred, gamed_deferred, resolved])
    assert resolution["deferred_excluded"] == 1 and resolution["deferred_after_coding"] == 1
    assert resolution["total"] == 2 and resolution["resolved"] == 1 and resolution["score"] == 50.0

    # _health_comparable: same weights is no longer enough -- version and security-tool coverage
    # are part of the formula's identity (a semgrep flake is a x0.89 multiplier drop on identical
    # weights; v2 vs v3 is a different formula outright).
    base_id = {"health_weights_used": {"security": 1.0}, "health_score_version": 3, "health_coverage_fraction": 1.0}
    assert _health_comparable(dict(base_id), dict(base_id))
    assert not _health_comparable({**base_id, "health_score_version": 2}, dict(base_id))
    assert not _health_comparable({**base_id, "health_coverage_fraction": 0.8}, dict(base_id))
    assert not _health_comparable({**base_id, "health_weights_used": {}}, dict(base_id))
    assert not _health_comparable(dict(base_id), {}), "a v2/v1 baseline lacking the keys reads not-comparable"

    # known_gaps end-to-end (Ruling 8): a finding remediation's OWN approved report already
    # explained must stop counting as gating, while a genuinely new, uncovered gating
    # finding still blocks -- silently disabling gating entirely would be as bad as the bug this
    # fixes, so both halves run through the real ScanReport.summary() path, not
    # a hand-typed summary dict.
    explained = repo_scan.Finding(finding_key="aaa111", tool="t", rule_id="r1", severity="high", raw_severity="HIGH", file="app.py", line=1, message="m")
    still_open = repo_scan.Finding(finding_key="bbb222", tool="t", rule_id="r2", severity="high", raw_severity="HIGH", file="app.py", line=2, message="m")
    gap_report = repo_scan.ScanReport(findings=(explained, still_open), metrics={}, tools=(), repo={}, deduped_count=0)
    gap_ids = _known_gap_finding_keys(["aaa111: no fixed version published yet, tracked upstream"], gap_report.findings)
    assert gap_ids == frozenset({"aaa111"}), gap_ids

    assert gap_report.summary()["gating_count"] == 2, gap_report.summary()
    assert gap_report.summary(known_gap_ids=gap_ids)["gating_count"] == 1  # bbb222 alone still gates

    # Route: a degraded scanner on the run's first measurement retries once; everything else -- a
    # clean measurement, a deterministic failure, any report lap, a terminal failure -- goes to the gate.
    route = make_metrics_route_after_compute()
    first = {"run_id": "r1", "lap": 0, "attempt": 1, "degraded": ["osv-scanner"]}
    assert route({"repo_scan": {"metrics_gate": first}}) == "retry"
    assert route({"repo_scan": {"metrics_gate": {**first, "attempt": 2}}}) == "gate", "one retry only"
    assert route({"repo_scan": {"metrics_gate": {**first, "lap": 1}}}) == "gate", "no retry inside a report lap"
    assert route({"repo_scan": {"metrics_gate": {**first, "degraded": []}}}) == "gate"
    assert route({"repo_scan": {"metrics_gate": first}, "run_failure": {"stage": "e2e"}}) == "gate"
    assert route({}) == "gate"

    # _parse_change: git's shortstat (every optional part) + rev-list count; empty diff -> zeros.
    assert _parse_change(" 3 files changed, 40 insertions(+), 2 deletions(-)\n\n5\n") == {"files": 3, "additions": 40, "deletions": 2, "commits": 5}
    assert _parse_change(" 1 file changed, 1 deletion(-)\n\n1\n") == {"files": 1, "additions": 0, "deletions": 1, "commits": 1}
    assert _parse_change("\n0\n") == {"files": 0, "additions": 0, "deletions": 0, "commits": 0}

    _demo_metrics_compute()
    _demo_e2e_current_after_run()
    print("metrics_nodes _demo: ok")


def _demo_e2e_current_after_run() -> None:
    """Against a real throwaway repo through `sh -c`: the app's toolchain rewrites a tracked file
    while e2e runs; e2e's finalize commits the tree it ran on and stamps that commit, so the measured
    sha -- metrics_compute's own commit plus bookkeeping -- is current; a real source change after
    e2e is not."""
    import asyncio
    import os
    import shutil
    import subprocess
    import tempfile
    from pathlib import Path
    from unittest.mock import patch

    from contextlib import AsyncExitStack

    from . import agent_sweep, e2e_nodes
    from .sandbox.provider import ExecResult

    sh = shutil.which("sh")
    if sh is None or shutil.which("git") is None:
        print("metrics_nodes e2e-current self-check: skipped (no sh/git on PATH)")
        return

    class _Sh:
        """Provider that runs each command through sh -c in a real temporary repo, with git config pinned so the
        host's settings never leak in."""
        def __init__(self, root: str) -> None:
            """Keeps the repo root and an environment that disables commit signing and stops git at the temp
            dir's parent."""
            self.root = root
            # The platform's commits must not depend on the host's git config (forced signing), and git
            # must never find a work tree enclosing the temp dir.
            self.env = {**os.environ, "GIT_CEILING_DIRECTORIES": os.path.dirname(root),
                        "GIT_CONFIG_COUNT": "1", "GIT_CONFIG_KEY_0": "commit.gpgsign", "GIT_CONFIG_VALUE_0": "false"}

        async def exec_in_sandbox(self, _thread_id: str, command: str, *, stdin: bytes | None = None, **_kw: Any) -> ExecResult:
            """Runs the command (the tree-write stand-in on the host) in the repo root and returns its exit code
            and output."""
            command = repo_files.host_shell_stand_in(command)  # the image's tree-write, on the host
            proc = subprocess.run([sh, "-c", command], cwd=self.root, env=self.env, input=stdin, capture_output=True)
            return ExecResult(proc.returncode, proc.stdout.decode("utf-8", "replace"), proc.stderr.decode("utf-8", "replace"))

    async def _no_sweep(_p: Any, _t: str) -> None:
        """Stand-in for the agent sweep, which would kill every process of its uid on this host."""
        return None  # the real sweep kills every process of its uid: never on the host running this check

    thread = "t-e2e-current"
    with tempfile.TemporaryDirectory() as tmp, \
            patch.object(agent_sweep, "sweep", _no_sweep), \
            patch.object(repo_scan, "start_background_refresh", lambda *_a, **_k: None):
        provider = _Sh(tmp)

        def sh_out(command: str) -> str:
            """Runs a command as the platform in the throwaway repo, asserts it succeeded, and returns its
            trimmed stdout."""
            result = asyncio.run(provider.exec_in_sandbox(thread, command, runs_as="platform"))
            assert result.ok, (command, result.stderr)
            return result.stdout.strip()

        def write(rel: str, text: str) -> None:
            """Writes a file into the throwaway repo, creating its folders."""
            Path(tmp, rel).parent.mkdir(parents=True, exist_ok=True)
            Path(tmp, rel).write_bytes(text.encode("utf-8"))

        write("apps/web/page.tsx", "export default 1;\n")
        write("apps/web/types.d.ts", '/// <reference path="./build/types/routes.d.ts" />\n')
        sh_out("git init -q && git config core.autocrlf false && git add -A && "
               "git -c user.name=t -c user.email=t@t commit -qm init")
        e2e = {"status": "passed", "attempt": 1, "commit": sh_out("git rev-parse HEAD")}  # the start stamp
        write("apps/web/types.d.ts", '/// <reference path="./dev/types/routes.d.ts" />\n')  # the dev server, mid-run
        asyncio.run(e2e_nodes._finalize_run(provider, thread, e2e, AsyncExitStack()))  # noqa: SLF001 -- e2e's own finalize
        # metrics_compute: its commit of the tree under measurement, then a bookkeeping commit.
        asyncio.run(git_ops.commit_all(provider, thread, "ai-dev-workflow: tree under final measurement"))
        write(".ai-dev-workflow/metrics-latest.json", "{}\n")
        asyncio.run(git_ops.commit_all(provider, thread, "ai-dev-workflow: metrics_report measurement"))
        sha = sh_out("git rev-parse HEAD")
        assert asyncio.run(_e2e_current(provider, thread, e2e, sha)), (
            "e2e ran on the rewritten tree", sh_out(f"git diff --name-only {e2e['commit']} {sha}"))
        write("apps/web/page.tsx", "export default 2;\n")  # a real code change after e2e
        asyncio.run(git_ops.commit_all(provider, thread, "fix"))
        assert not asyncio.run(_e2e_current(provider, thread, e2e, sh_out("git rev-parse HEAD"))), "stale after a source change"
        # start_file_finish after e2e (5H check 3): the start file's routes and the rendered CI workflow leave e2e
        # current; a changed process does not, and neither does a file that no longer parses.
        app = start_file._demo_pair()  # noqa: SLF001
        write(start_file.PATH, start_file.dumps(app))
        asyncio.run(git_ops.commit_all(provider, thread, "e2e run (passed)"))
        e2e = {**e2e, "commit": sh_out("git rev-parse HEAD")}
        write(start_file.PATH, start_file.dumps(start_file.with_routes(app, [{"path": "/notes", "access": "signed_in"}], ["/"])))
        write(start_file.WORKFLOW_PATH, "name: ratifyr\n")
        sh_out(f"git add -f {start_file.WORKFLOW_PATH} && git -c user.name=t -c user.email=t@t commit -qam routes")
        assert asyncio.run(_e2e_current(provider, thread, e2e, sh_out("git rev-parse HEAD"))), "the routes and workflow only"
        moved = {**app, "processes": {**app["processes"], "web": {**app["processes"]["web"], "start": {"dev": "x", "prod": "y"}}}}
        for after in (start_file.dumps(moved), "{"):
            write(start_file.PATH, after)
            asyncio.run(git_ops.commit_all(provider, thread, "start"))
            assert not asyncio.run(_e2e_current(provider, thread, e2e, sh_out("git rev-parse HEAD"))), after[:40]

        # Auth Phase 3a, R9, against real git (the sweep stood in for: its kill -1 never runs on the
        # host): HEAD recorded as the measurement starts. The tree still holds exactly its work ->
        # bound; the platform's bookkeeping dirt -> still bound; a work file the measurement left
        # behind -> void; a commit since (HEAD moved) -> void, naming the path; at the new HEAD, bound.
        measured = sh_out("git rev-parse HEAD")
        assert asyncio.run(unbound_reason(provider, thread, measured)) is None
        write(".ai-dev-workflow/metrics-latest.json", '{"x": 1}\n')
        assert asyncio.run(unbound_reason(provider, thread, measured)) is None, "the bookkeeping folder is the platform's"
        write("APPROVALS.md", "# Approvals\n| plan | r1 | abc | now |\n")
        assert "APPROVALS.md" in (asyncio.run(unbound_reason(provider, thread, measured)) or ""), "exact paths only when passed"
        assert asyncio.run(unbound_reason(provider, thread, measured, platform_paths=frozenset({"APPROVALS.md"}))) is None, (
            "the platform's own exact post-measurement path (finalize passes R156's list) is not an unmeasured change"
        )
        write("apps/web/new.tsx", "export const n = 1;\n")
        assert "apps/web/new.tsx" in (asyncio.run(unbound_reason(provider, thread, measured, platform_paths=frozenset({"APPROVALS.md"}))) or ""), (
            "a work path outside the exact list still voids"
        )
        dirty = asyncio.run(unbound_reason(provider, thread, measured))
        assert dirty and "changed during the measurement" in dirty and "apps/web/new.tsx" in dirty, dirty
        asyncio.run(git_ops.commit_all(provider, thread, "a commit after the measurement started"))
        assert sh_out("git rev-parse HEAD") != measured and not sh_out("git status --porcelain"), "HEAD moved, tree clean"
        moved = asyncio.run(unbound_reason(provider, thread, measured))
        assert moved and "apps/web/new.tsx" in moved and measured[:12] in moved, moved
        assert asyncio.run(unbound_reason(provider, thread, sh_out("git rev-parse HEAD"))) is None
        assert asyncio.run(unbound_reason(provider, thread, "0" * 40)), "a commit git can't compare with voids, never passes"
        assert asyncio.run(unbound_reason(provider, thread, None)) == "the measured commit is unknown"


def _demo_metrics_compute() -> None:
    """metrics_compute_node with every collaborator faked: the blocking agent sweep, then the commit,
    then the refresh cancelled; coverage promoted with the commit stamp, the README re-checked on this
    tree, a stale e2e marked stale, the measurement handed to report_gate in state (every key T6/T7
    read), the retry counter reset per lap, and no delivery stamping here. R9: after the last
    measuring step a second blocking sweep and the bound check, before the bookkeeping commit; a tree
    that moved (or a sweep that failed) voids the measurement and routes an infrastructure retry."""
    import asyncio
    import sys
    from contextlib import ExitStack
    from types import SimpleNamespace
    from unittest.mock import patch

    from . import code_health, config_inventory, exit_nodes, session_store
    from .gates import test_coverage_gate
    from .gates.coverage_parsing import CoverageGap
    from .sandbox.provider import ExecResult

    order: list[str] = []
    written: dict[str, str] = {}

    class _Provider:
        """Fake provider answering the diff shortstat and the e2e-to-measured file diff; everything else
        succeeds empty."""
        async def exec_in_sandbox(self, _thread_id: str, command: str, **_kw: Any) -> ExecResult:
            """Answers git diff --shortstat and the platform's name-only diff between e2e's commit and the
            measured one."""
            if command.startswith("git diff --shortstat"):
                return ExecResult(0, " 2 files changed, 30 insertions(+)\n\n3\n", "")
            if command.startswith("GIT_NO_REPLACE_OBJECTS=1 git diff --name-only old0 sha1") and _kw.get("runs_as") == "platform":
                return ExecResult(0, "apps/web/page.tsx\n", "")  # e2e's commit is behind the measured one
            return ExecResult(0, "", "")

    sweep_fails: list[bool] = [False]
    moved_answer: list[list[str]] = [[]]

    async def _sweep(_p: Any, _t: str) -> bool:
        """Stand-in for the agent sweep: records its turn and fails once when told to."""
        order.append("sweep")
        if sweep_fails[0]:
            sweep_fails[0] = False  # the start sweep only
            raise RuntimeError("agent sweep: the kill step failed for thread_id=t1 (exit 1: sudo: boom)")
        return True

    async def _moved(_p: Any, _t: str, sha: str) -> list[str]:
        """Stand-in for git_ops.moved_since: records the bound check and returns the scripted moved paths."""
        order.append("bound")
        assert sha == "sha1", sha  # HEAD as the measurement started
        return list(moved_answer[0])

    async def _commit_paths(*_a: Any, **_k: Any) -> None:
        """Stand-in for git_ops.commit_paths that records the bookkeeping commit."""
        order.append("bookkeeping")

    async def _readme(_p: Any, _t: str) -> tuple[list[str], list[str]]:
        """Stand-in for the README check returning one blocking and one advisory problem."""
        return ["README.md has no H1 title"], ["a table-of-contents link resolves to no heading"]

    async def _commit_all(_p: Any, _t: str, _m: str) -> None:
        """Stand-in for git_ops.commit_all that records the commit."""
        order.append("commit")

    async def _cancel(_t: str) -> None:
        """Stand-in for cancelling the background refresh that records the call."""
        order.append("cancel")

    async def _head(_p: Any, _t: str) -> str:
        """Stand-in for the head commit: sha1."""
        return "sha1"

    async def _session(_t: str) -> dict[str, Any]:
        """Stand-in for the session row: owner, repo and both branches."""
        return {"owner": "acme", "repo": "widget", "source_branch": "main", "work_branch": "ai-dev-workflow/s1"}

    compared: list[tuple[list[str], str, str, str, str, str, str | None]] = []
    sign_in_answer: list[Any] = [[]]
    branch_at: list[bool] = [True]
    pushed: list[str] = []

    async def _sign_in_changes(_t: str, files: list[str], *, owner: str, repo: str, source_branch: str,
                               work_branch: str, sha: str, baseline: str | None = None) -> list[str] | None:
        """Stand-in for config_inventory.sign_in_changes: records the comparison and returns the scripted
        changed files."""
        order.append("compare")
        compared.append((list(files), owner, repo, source_branch, work_branch, sha, baseline))
        if isinstance(sign_in_answer[0], Exception):
            raise sign_in_answer[0]
        return sign_in_answer[0]

    async def _work_branch_at(_t: str, *, owner: str, repo: str, work_branch: str, sha: str) -> bool:
        """Stand-in for config_inventory.work_branch_at: records the check and returns whether the work branch
        is at the measured commit."""
        order.append("branch")
        assert (owner, repo, work_branch, sha) == ("acme", "widget", "ai-dev-workflow/s1", "sha1")
        return branch_at[0]

    async def _push(_p: Any, _t: str, *, work_branch: str) -> None:
        """Stand-in for git_ops.push_head that records the pushed branch."""
        order.append("push")
        pushed.append(work_branch)

    async def _measure(_p: Any, _t: str, **_kw: Any) -> Any:
        """Stand-in for coverage measurement returning fixed rates and one gap."""
        order.append("coverage")
        return 96.0, 91.0, [CoverageGap("apps/web/a.ts", 50.0, 40.0)], "", []

    async def _health(_p: Any, _t: str, *, owner: str, repo: str, sha: str) -> dict[str, Any]:
        """Stand-in for compute_code_health returning a fixed section for the measured commit."""
        order.append("code_health")
        assert (owner, repo, sha) == ("acme", "widget", "sha1")
        return {"sha": sha, "category": {"score": 88}, "degraded": ["checkov"], "metrics": {"duplication": {"percent": 1.5, "clones": [{"path": "a.ts"}]}}}

    async def _allowlist() -> tuple[tuple[str, ...], tuple[str, ...]]:
        """Stand-in for the org gitleaks allowlist: empty."""
        return (), ()

    eval_status = {"status": "evaluated"}
    scanned_browser: list[Any] = []

    async def _scan(_p: Any, _t: str, **kw: Any) -> repo_scan.ScanReport:
        """Stand-in for run_repo_scan: records the browser outcomes, asserts the full profile with eval, and
        returns an empty report."""
        order.append("scan")
        scanned_browser.append(kw.get("browser_outcomes"))
        assert kw["include_eval"] and "tools" not in kw, "full profile + eval, no networked `outdated`"
        return repo_scan.ScanReport(findings=(), metrics={}, tools=(), repo={}, deduped_count=0, ac_execution=dict(eval_status))

    async def _read(_p: Any, _t: str, _path: str) -> str | None:
        """Stand-in for repo_files.read_repo_file: every file is missing."""
        return None

    async def _write(_p: Any, _t: str, path: str, content: str) -> None:
        """Stand-in for repo_files.write_repo_file that keeps what was written."""
        written[path] = content

    async def _noop(*_a: Any, **_k: Any) -> None:
        """Stand-in that does nothing (the ledger append)."""
        return None

    async def _ledger(*_a: Any) -> list[dict[str, Any]]:
        """Stand-in for the spec ledger: one active criterion that was never coded."""
        return [{"kind": "acceptance_criterion", "id": "US-0009.1", "status": "active"}]  # never coded: carried over

    async def _no_rows(*_a: Any) -> list[dict[str, Any]]:
        """Stand-in for the traceability matrix builder: no rows."""
        return []

    async def _manifest(_p: Any, _t: str, tech_stack: Any) -> tuple[list[str], list[str]]:
        """Stand-in for exit_nodes.complete_manifest returning one manifest problem; asserts the tech stack
        comes from state."""
        assert tech_stack == {}, "the tech stack comes from state"
        return ["manifest.json has no test_command for this stack"], []

    def _run(state: dict[str, Any], health: Any = _health, only_bypass: Any = None) -> dict[str, Any]:
        """Runs metrics_compute_node for a state with every collaborator patched, optionally with a different
        Code Health stub and bypass weighting."""
        me = sys.modules[__name__]
        with ExitStack() as stack:
            if only_bypass is not None:
                stack.enter_context(patch.object(code_health, "report_only_bypass", only_bypass))
            for target, name, value in (
                (sandbox_registry, "get", lambda _t: object()),
                (me, "get_sandbox_provider", lambda: _Provider()),
                (agent_sweep, "sweep", _sweep), (git_ops, "moved_since", _moved),
                (readme_gate, "check_readme", _readme),
                (git_ops, "commit_all", _commit_all), (git_ops, "head_commit", _head), (git_ops, "commit_paths", _commit_paths),
                (repo_scan, "cancel_background_refresh", _cancel), (repo_scan, "org_gitleaks_allowlist", _allowlist),
                (repo_scan, "run_repo_scan", _scan), (session_store, "get_session", _session),
                (test_coverage_gate, "measure_coverage", _measure), (code_health, "compute_code_health", health),
                (repo_files, "read_repo_file", _read), (repo_files, "write_repo_file", _write),
                (repo_files, "append_ledger_entry", _noop), (spec_ledger, "load_ledger", _ledger),
                (me, "_build_traceability_matrix", _no_rows), (exit_nodes, "complete_manifest", _manifest),
                (config_inventory, "sign_in_changes", _sign_in_changes), (config_inventory, "work_branch_at", _work_branch_at),
                (git_ops, "push_head", _push),
                # Delivery for the hours-saved discount: 1 of 2 requested criteria passes this lap.
                (exit_criteria, "criteria_inputs_from_state", lambda _s, m: SimpleNamespace(
                    own_ac_ids=("US-0001.1", "US-0001.2"), per_ac={"US-0001.1": {"status": "pass"}},
                    ac_execution=m["ac_execution"],
                )),
            ):
                stack.enter_context(patch.object(target, name, value))
            return asyncio.run(metrics_compute_node(state, {"configurable": {"thread_id": "t1"}}))  # type: ignore[arg-type]

    e2e = {"screenshots": ["a.png", "b.png"], "auth_check": {"passed": True, "run_id": "r1", "lap": 0},
           "zap": {"status": "complete", "run_id": "r1", "lap": 0, "alerts": []},
           "prod_routes": {"status": "complete", "run_id": "r1", "lap": 0, "rows": []},
           "ui_probe": {"status": "passed", "run_id": "r1", "lap": 0}}
    _demo_mc_measurement(_run, order, written, eval_status, e2e)
    _demo_mc_laps_and_staleness(_run, e2e, scanned_browser)
    _demo_mc_sign_in(_run, e2e, order, compared, pushed, sign_in_answer, branch_at)
    _demo_mc_void(_run, e2e, order, moved_answer, sweep_fails)
    _demo_mc_sandbox_lost_and_git()
    _demo_coverage_step_void()


def _demo_coverage_step_void() -> None:
    """A coverage step that wrote only dependency files keeps the measurement; any other path, or an unknown
    start commit, voids it; HEAD unmoved leaves it to the bound check."""
    import asyncio
    from unittest.mock import patch

    moved = ["requirements-dev.txt", "apps/web/package.json"]

    async def _moved(_p: Any, _t: str, sha: str) -> list[str]:
        """Stand-in for git_ops.moved_since from the commit before the coverage step."""
        assert sha == "sha0", sha
        return list(moved)

    def run(before: str | None, after: str | None) -> str | None:
        """_coverage_step_void with moved_since faked."""
        with patch.object(git_ops, "moved_since", _moved):
            return asyncio.run(_coverage_step_void(object(), "t1", before, after))

    assert run("sha1", "sha1") is None, "HEAD unmoved: the bound check's"
    assert run("sha0", "sha1") is None, "dependency files only"
    moved.append("app/main.py")
    reason = run("sha0", "sha1")
    assert reason and "app/main.py" in reason and "requirements-dev.txt" not in reason, reason
    assert run(None, "sha1") == "the commit before the coverage step is unknown"


def _demo_mc_measurement(_run: Any, order: list[str], written: dict[str, str], eval_status: dict[str, str], e2e: dict[str, Any]) -> None:
    """The measurement handed to report_gate: order, coverage, Code Health (A49), productivity, stamped e2e blocks, README."""
    out = _run({"run_id": "r1", "provider": "claude", "run_baseline_commit": "base", "e2e": e2e,
                "metrics_report": {"metrics": {"readme": {"owned": True, "problems": ["no License section"]}}}})
    # Coverage between two sweep-and-commits: its dependency-file writes land in the measured commit.
    assert order[:7] == ["sweep", "commit", "cancel", "coverage", "sweep", "commit", "cancel"], order
    # R9: HEAD recorded before the measurement (sha1); after its last step -- the live scan, the
    # sign-in push and comparison -- a second blocking sweep, then the bound check, then the
    # bookkeeping commit. A bound measurement carries no void, and goes to the gate.
    tail = order[order.index("scan"):]
    assert tail[-3:] == ["sweep", "bound", "bookkeeping"] and order.count("sweep") == 3, order
    m = out["report_measurement"]
    assert (m["run_id"], m["lap"], m["sha"]) == ("r1", 0, "sha1"), m
    assert m["coverage"] == {
        "line_rate": 96.0, "branch_rate": 91.0, "commit": "sha1",
        "gaps": [{"file": "apps/web/a.ts", "line_rate": 50.0, "branch_rate": 40.0}],
    }, m["coverage"]
    assert out["repo_scan"]["coverage"] == m["coverage"], "promoted onto state, stamped with the commit"
    assert m["code_health"]["category"]["score"] == 88 and m["duplication_percent"] == 1.5 and m["degraded_tools"] == ["checkov"]
    assert m["duplication_clones"] == [{"path": "a.ts"}]
    # A49: the stored Code Health section weighs this run's inherited bypass findings (the keys exit
    # criterion 1 exempts) at report-only weight; a key seen more often now, or no brownfield
    # snapshot, inherits nothing.
    bypass_id = "opt.aidw.semgrep-rules.aidw-platform.auth-bypass-token-validation-off-dotnet"
    k_section = {"sha": "sha1", "category": {"score": 70}, "degraded": [], "metrics": {}, "gating_findings": [
        {"finding_key": "K", "rule_id": bypass_id}, {"finding_key": "K", "rule_id": bypass_id},
        {"finding_key": "f1", "rule_id": "js.eval"}]}

    async def _k_health(_p: Any, _t: str, **_kw: Any) -> dict[str, Any]:
        """Stand-in for compute_code_health returning the bypass-findings section."""
        return k_section

    recorded: list[tuple[Any, Any]] = []

    def _recorder(section: dict[str, Any], keys: Any) -> dict[str, Any]:
        """Stand-in for report_only_bypass: records the section and the exempt keys and marks the section."""
        recorded.append((section, keys))
        return {**section, "marker": True}

    for snapshot, want in (({"greenfield": False, "bypass_counts": {"K": 2}}, frozenset({"K"})),
                           ({"greenfield": False, "bypass_counts": {"K": 1}}, frozenset()), (None, frozenset())):
        k_state = {"run_id": "r1", "provider": "claude", "e2e": e2e, **({"baseline_snapshot": snapshot} if snapshot else {})}
        k_m = _run(k_state, health=_k_health, only_bypass=_recorder)["report_measurement"]
        assert recorded[-1] == (k_section, want) and k_m["code_health"]["marker"] is True, (snapshot, recorded[-1])
    def _demo_mc_measurement_rest() -> None:
        """Checks the change and productivity measures, and that unevaluated suites leave hours saved unknown."""
        assert m["change"] == {"files": 2, "additions": 30, "deletions": 0, "commits": 3} and m["productivity"]["added_lines"] == 30
        p = m["productivity"]
        assert p["estimated_hours_saved"] == round(p["raw_hours"] * 0.5 * (1.0 - workflow_config.AIDW_REVIEW_OVERHEAD_FRACTION), 1), p
        # Suites not evaluated: Delivery is not measured, so hours saved is unknown (None), never 0.0.
        eval_status["status"] = "not_evaluated"
        unevaluated = _run({"run_id": "r1", "provider": "claude", "run_baseline_commit": "base", "e2e": e2e})["report_measurement"]
        assert unevaluated["productivity"]["estimated_hours_saved"] is None, unevaluated["productivity"]
        eval_status["status"] = "evaluated"
        assert m["carried_over_ac_ids"] == ["US-0009.1"] and m["risk_accepted"] == [], m
        assert m["screenshots"] == 2 and m["auth_check"]["passed"] and m["e2e_current"] is True
        assert m["zap"] == e2e["zap"], m["zap"]  # criterion 13's scan, stamped with this run and lap
        assert m["prod_routes"] == e2e["prod_routes"], m["prod_routes"]  # the production route check, stamped alike
        assert m["ui_probe"] == e2e["ui_probe"], m["ui_probe"]  # criterion 14's probe, stamped alike
        for other in ({"run_id": "r0"}, {"lap": 1}):
            moved = _run({"run_id": "r1", "provider": "claude", "e2e": {**e2e, "ui_probe": {**e2e["ui_probe"], **other}}})
            assert moved["report_measurement"]["ui_probe"] is None, other
        for other in ({"run_id": "r0"}, {"lap": 1}):
            moved = _run({"run_id": "r1", "provider": "claude", "e2e": {**e2e, "prod_routes": {**e2e["prod_routes"], **other}}})
            assert moved["report_measurement"]["prod_routes"] is None, other
        for other in ({"run_id": "r0"}, {"lap": 1}):
            moved = _run({"run_id": "r1", "provider": "claude", "e2e": {**e2e, "zap": {**e2e["zap"], **other}}})
            assert moved["report_measurement"]["zap"] is None, other
        # The README the leg owns is re-checked on this tree: lap 0's "no License section" is gone.
        assert m["readme_problems"] == ["README.md has no H1 title"], m["readme_problems"]
        assert out["metrics_report"]["metrics"]["readme"] == {
            "owned": True, "problems": ["README.md has no H1 title"],
            "advisories": ["a table-of-contents link resolves to no heading"],
        }, out["metrics_report"]["metrics"]["readme"]
        assert m["manifest_problems"] == ["manifest.json has no test_command for this stack"]
        assert out["repo_scan"]["metrics_gate"] == {"run_id": "r1", "lap": 0, "attempt": 1, "degraded": ["checkov"]}
        assert "regression_gate" not in out["metrics_report"]["metrics"] and "traceability-matrix.md" not in written
    _demo_mc_measurement_rest()


def _demo_mc_laps_and_staleness(_run: Any, e2e: dict[str, Any], scanned_browser: list[Any]) -> None:
    """Another lap's probe never counts; a stale e2e is marked stale; browser outcomes only when current and stamped."""
    # A stale probe (another lap) never counts; the attempt counter restarts in a new lap.
    lap1 = {"run_id": "r1", "provider": "claude", "e2e": e2e,
            "report_gate": {"run_id": "r1", "laps": 1}, "repo_scan": {"metrics_gate": {"run_id": "r1", "lap": 0, "attempt": 2}}}
    out1 = _run(lap1)
    assert out1["report_measurement"]["auth_check"] is None and out1["repo_scan"]["metrics_gate"]["attempt"] == 1, out1["repo_scan"]
    assert out1["report_measurement"]["zap"] is None, "lap 0's scan never counts in lap 1"
    assert out1["report_measurement"]["change"] is None, "no baseline commit, no change summary"
    assert out1["report_measurement"]["productivity"]["estimated_hours_saved"] is None, "unmeasured change: hours unknown, not 0"
    # e2e ran on an older commit (the compliance audit's fix pass came after it): marked stale, its
    # probe and Lighthouse dropped -- report_gate re-runs it; e2e at the measured commit is current.
    ran = {**e2e, "status": "passed", "commit": "old0", "lighthouse": {"accessibility": 100}}
    m_stale = _run({"run_id": "r1", "provider": "claude", "e2e": ran})["report_measurement"]
    assert m_stale["e2e_current"] is False and m_stale["e2e"]["status"] == "stale", m_stale["e2e"]
    assert "old0" in m_stale["e2e"]["skipped_reason"] and m_stale["auth_check"] is None and m_stale["lighthouse"] is None
    assert m_stale["zap"] is None, "an older tree's scan is dropped"
    m_fresh = _run({"run_id": "r1", "provider": "claude", "e2e": {**ran, "commit": "sha1"}})["report_measurement"]
    assert m_fresh["e2e_current"] is True and m_fresh["e2e"]["status"] == "passed", m_fresh["e2e"]
    assert m_fresh["lighthouse"] == {"accessibility": 100} and m_fresh["auth_check"]["passed"]
    # Browser outcomes reach the Eval layer only as e2e_run captured them into state (spec §6.1), and
    # only when current and stamped with this run and lap -- like the auth probe; never a tree find.
    outcomes = {"[US-0001.1] adds": "pass"}
    browser = {"run_id": "r1", "lap": 0, "commit": "sha1", "outcomes": outcomes}
    for e2e_state, want in (
        ({**ran, "commit": "sha1", "browser_outcomes": browser}, outcomes),
        ({**ran, "commit": "old0", "browser_outcomes": {**browser, "commit": "old0"}}, None),  # stale e2e
        ({**ran, "commit": "sha1", "browser_outcomes": {**browser, "lap": 1}}, None),  # another lap's
        ({**ran, "commit": "sha1", "browser_outcomes": {**browser, "run_id": "r0"}}, None),  # another run's
        ({**ran, "commit": "sha1"}, None),  # nothing captured
    ):
        _run({"run_id": "r1", "provider": "claude", "e2e": e2e_state})
        assert scanned_browser[-1] == want, (e2e_state.get("browser_outcomes"), scanned_browser[-1])


def _demo_mc_sign_in(_run: Any, e2e: dict[str, Any], order: list[str], compared: list[Any], pushed: list[str], sign_in_answer: list[Any], branch_at: list[bool]) -> None:
    """R53/R106/R133/R144/R150/R151 and R135: the sign-in comparison at the measured commit, on GitHub."""
    # R53 as amended by R106/R133/R144/R150/R151: the sign-in comparison is measured HERE, at the
    # measured commit, through config_inventory.sign_in_changes -- on GitHub, against <source_branch>,
    # never the sandbox's .git, and never read at exit -- under preserve and under off. HEAD is pushed
    # to the session row's work branch first: GitHub must hold the measured commit on the branch the
    # PR merges. The files are access_policy.sign_in_evidence_files' (deduplicated, sorted; [] under
    # off, where R151's stripped-signature check alone applies); a comparison that fails is None
    # ("could not be established"), never [].
    preserve = {"posture": "preserve", "policy_version": "1", "detected": {"evidence": [
        {"file": "middleware.ts", "signature": "clerkMiddleware("}, {"file": "app/layout.tsx", "signature": "ClerkProvider"},
        {"file": "middleware.ts", "signature": "auth.protect("},
    ]}}
    sign_in_answer[0] = ["middleware.ts"]
    out_pres = _run({"run_id": "r1", "provider": "claude", "e2e": e2e, "app_auth": preserve})
    m_pres = out_pres["report_measurement"]
    assert m_pres["sign_in_changed"] == ["middleware.ts"] and m_pres["repo"] == "acme/widget", m_pres
    assert compared[-1] == (["app/layout.tsx", "middleware.ts"], "acme", "widget", "main", "ai-dev-workflow/s1", "sha1", None), compared[-1]
    # [-5:-3]: R9's sweep, bound check and bookkeeping commit close every measurement.
    assert order[-5:-3] == ["push", "compare"] and pushed[-1] == "ai-dev-workflow/s1", (
        "R144/R150: the PR's branch on GitHub gets the measured commit before it is compared there", order, pushed)
    assert "app_auth" not in out_pres, "no acknowledgment: the checkpointed app_auth is left alone"
    # R151: off enforces nothing either -- the same comparison, with no protected files, is the
    # sign-in-removed check.
    _run({"run_id": "r1", "provider": "claude", "e2e": e2e, "app_auth": {"posture": "off", "policy_version": "1"}})
    assert compared[-1][0] == [] and order[-5:-3] == ["push", "compare"], (compared[-1], order)
    # R135: an admin's acknowledgment settles it for the session. Nothing is compared, and the measured
    # commit goes back on the checkpointed app_auth as the session's sign-in baseline -- R150: only once
    # GitHub's head of the work branch is that commit...
    calls = len(compared)
    acked = {**preserve, "auth_change_ack": {"acknowledged_by": "ada"}}
    out_ack = _run({"run_id": "r1", "provider": "claude", "e2e": e2e, "app_auth": acked})
    assert out_ack["report_measurement"]["sign_in_changed"] == [] and len(compared) == calls, "nothing left to compare"
    assert order[-5:-3] == ["push", "branch"], order
    assert out_ack["app_auth"] == {**acked, "sign_in_baseline": "sha1"}, out_ack.get("app_auth")
    branch_at[0] = False
    off_branch = _run({"run_id": "r1", "provider": "claude", "e2e": e2e, "app_auth": acked})
    assert off_branch["report_measurement"]["sign_in_changed"] == [] and "app_auth" not in off_branch, (
        "R150: a commit that isn't the PR branch's head never becomes the baseline")
    branch_at[0] = True
    # ...which a later run of the session (no acknowledgment of its own) diffs from.
    _run({"run_id": "r1", "provider": "claude", "e2e": e2e, "app_auth": {**preserve, "sign_in_baseline": "sha0"}})
    assert compared[-1] == (["app/layout.tsx", "middleware.ts"], "acme", "widget", "main", "ai-dev-workflow/s1", "sha1", "sha0"), compared[-1]
    sign_in_answer[0] = RuntimeError("GitHub unreachable")
    assert _run({"run_id": "r1", "provider": "claude", "e2e": e2e, "app_auth": preserve})["report_measurement"]["sign_in_changed"] is None
    sign_in_answer[0] = []
    # Enforce: the platform's own probe judges sign-in (criterion 7), so nothing is pushed or compared here.
    calls, pushes = len(compared), len(pushed)
    m_enf = _run({"run_id": "r1", "provider": "claude", "e2e": e2e, "app_auth": {"posture": "enforce", "policy_version": "1"}})[
        "report_measurement"]
    assert m_enf["sign_in_changed"] is None, m_enf
    assert (len(compared), len(pushed)) == (calls, pushes), (compared[calls:], pushed[pushes:])
    # The display copy never shows a posture-less dict: a legacy checkpoint resolves first.
    legacy_display = _run({"run_id": "r1", "provider": "claude", "e2e": e2e})["metrics_report"]["metrics"]["app_auth"]
    assert legacy_display["policy_version"] == "legacy" and "posture" in legacy_display, legacy_display


def _demo_mc_void(_run: Any, e2e: dict[str, Any], order: list[str], moved_answer: list[list[str]], sweep_fails: list[bool]) -> None:
    """R9: a tree that moved, or a failed start sweep, voids the measurement and routes a retry."""
    # R9: the tree moved under the measurement -- a work file it left behind, or a commit since HEAD
    # was recorded (git_ops.moved_since names both). The measurement is void: report_gate refuses it,
    # and it reruns as metrics_compute's own infrastructure retry -- in a report lap too, within the
    # attempt budget, never after a terminal failure -- not a redraft.
    moved_answer[0] = ["apps/web/leftover.ts"]
    void = _run({"run_id": "r1", "provider": "claude", "e2e": e2e, "report_gate": {"run_id": "r1", "laps": 1}})
    vm, vg = void["report_measurement"], void["repo_scan"]["metrics_gate"]
    assert "apps/web/leftover.ts" in vm["voided"] and "sha1" in vm["voided"] and vg["voided"] == vm["voided"], (vm, vg)
    assert (vg["lap"], vg["attempt"]) == (1, 1), vg
    route = make_metrics_route_after_compute()
    assert route({"repo_scan": void["repo_scan"]}) == "retry", "a void measurement reruns, in a report lap too"
    assert route({"repo_scan": {"metrics_gate": {**vg, "attempt": 2}}}) == "gate", "within the attempt budget"
    assert route({"repo_scan": void["repo_scan"], "run_failure": {"stage": "e2e"}}) == "gate"
    moved_answer[0] = []
    # A kill that failed before the measurement voids it as well -- and the end sweep still runs
    # before the bookkeeping commit (final review, Important 2: `voided or ...` used to skip it).
    sweep_fails[0] = True
    order.clear()
    unswept = _run({"run_id": "r1", "provider": "claude", "e2e": e2e})["report_measurement"]
    assert unswept["voided"].startswith("the agent sweep before the measurement failed: "), unswept.get("voided")
    assert order.count("sweep") == 3 and order[-3:] == ["sweep", "bound", "bookkeeping"], order


def _demo_mc_sandbox_lost_and_git() -> None:
    """No sandbox: a measurement that says so; a git failure is not measured."""
    import asyncio
    from unittest.mock import patch

    from .sandbox.provider import ExecResult

    # No sandbox: a measurement that says so, never a stale one.
    with patch.object(sandbox_registry, "get", lambda _t: None):
        lost = asyncio.run(metrics_compute_node({"run_id": "r1"}, {"configurable": {"thread_id": "t1"}}))  # type: ignore[arg-type]
    assert lost["report_measurement"] == {"run_id": "r1", "lap": 0, "sha": None, "sandbox_lost": True}, lost

    # A git failure is "not measured" (None), never a measured "changed nothing".
    class _GitFails:
        """Fake provider whose every git command fails with a bad revision."""
        async def exec_in_sandbox(self, _thread_id: str, _command: str, **_kw: Any) -> ExecResult:
            """Fails with git's bad-revision error."""
            return ExecResult(128, "", "fatal: bad revision 'base..HEAD'")

    assert asyncio.run(_change_summary(_GitFails(), "t1", "base")) is None


def _demo_badge_line() -> None:
    """_with_badge_line: under the title, idempotent, replaces an older line, leaves a title-less README
    alone, and readme_gate sees the same description."""
    readme = "# App\n\nShort description.\n\n## Install\n"
    once = _with_badge_line(readme, "![a](u1)")
    assert once == f"# App\n\n![a](u1) {_BADGES_MARKER}\n\nShort description.\n\n## Install\n", once
    assert _with_badge_line(once, "![a](u1)") == once
    assert _with_badge_line(once, "![a](u2)") == once.replace("u1", "u2")
    assert _with_badge_line("# App", "![a](u)") == f"# App\n\n![a](u) {_BADGES_MARKER}\n"
    assert _with_badge_line("App\n===\n", "![a](u)") == "App\n===\n"
    long_description = "# App\n\n" + "x" * 130 + "\n\n## Install\n"
    assert readme_gate.readme_advisories(_with_badge_line(long_description, "![a](u)")) == readme_gate.readme_advisories(long_description) != []
    assert readme_gate.readme_problems(once) == readme_gate.readme_problems(readme)
    print("metrics_nodes badge line self-check: all assertions passed")


def _demo_start_file_measure() -> None:
    """_start_file_measure: None without a file; the stack, the sample diff and whether this run changed it."""
    import asyncio
    from types import SimpleNamespace
    from unittest.mock import patch

    app = {"processes": {"web": {"cwd": ".", "tier": "ui", "start": {"prod": "npm start"}}}, "config": []}
    seen: list[str] = []

    class _Box:
        """A sandbox whose git diff names appscan.json."""
        async def exec_in_sandbox(self, _t: str, cmd: str, **_kw: Any) -> Any:
            seen.append(cmd)
            return SimpleNamespace(ok=True, stdout="appscan.json\n", stderr="")

    state = {"run_baseline_commit": "b" * 40, "stages": {"tech-stack": {"approved_content": {"catalog_stack": "nextjs-flask"}}}}

    async def read_none(_p: Any, _t: str) -> Any:
        """No start file."""
        return None, "absent"

    async def read_app(_p: Any, _t: str) -> Any:
        """A valid start file."""
        return app, ""
    with patch.object(start_file, "read", read_none):
        assert asyncio.run(_start_file_measure(_Box(), "t", state)) is None
    with patch.object(start_file, "read", read_app), patch.object(start_file, "sample", lambda stack: app if stack == "nextjs-flask" else None):
        got = asyncio.run(_start_file_measure(_Box(), "t", state))
        assert got == {"stack": "nextjs-flask", "differs": [], "changed": True}, got
        assert seen[-1].startswith("GIT_NO_REPLACE_OBJECTS=1 git diff --name-only ") and seen[-1].endswith(" HEAD -- appscan.json")
        assert asyncio.run(_start_file_measure(_Box(), "t", {}))["changed"] is None, "no baseline: not measured"
    print("metrics_nodes start-file self-check: all assertions passed")


def _demo_start_file_finish() -> None:
    """start_file_finish_node: the plan's routes, the e2e boot's sign-in names as placeholders and the workflow in
    one commit; a person's workflow stays; no start file, no write; a failing commit never raises; no sandbox,
    nothing."""
    import asyncio
    from unittest.mock import AsyncMock, patch

    from . import graph, repo_test_config, session_store

    app = {"processes": {"web": {"cwd": ".", "tier": "ui", "start": {"prod": "npm start"}}}, "config": []}
    rules = [{"id": "R1", "origin": "ui", "method": "GET", "route": "/", "access": "anonymous", "roles": []}]
    state = {"stages": {"plan": {"approved_content": {"access_rules": rules}},
                        "tech-stack": {"approved_content": {"catalog_stack": "nextjs-flask"}}}}

    def finish(file: Any, workflow: str | None, commit: Any = None, run: dict[str, Any] = state) -> tuple[dict[str, Any], list[Any], Any]:
        """Runs the node over a repository with start file `file` and workflow `workflow`; returns (update,
        files written, the commit mock)."""
        written: list[Any] = []

        async def save(_p: Any, _t: str, doc: dict[str, Any]) -> None:
            written.append((start_file.PATH, doc))

        async def write(_p: Any, _t: str, path: str, text: str) -> None:
            written.append((path, text))
        commit = commit or AsyncMock()
        with patch.object(sandbox_registry, "get", lambda _t: object()), patch(f"{__name__}.get_sandbox_provider", lambda: None), \
                patch.object(start_file, "read", AsyncMock(return_value=(file, "" if file else "absent"))), \
                patch.object(start_file, "save", save), patch.object(repo_files, "write_repo_file", write), \
                patch.object(repo_files, "read_repo_file", AsyncMock(return_value=workflow)), \
                patch.object(start_file, "render_workflow", lambda stack, doc, branch, allowed: (
                    f"# ratifyr-managed: x\n# {stack} {branch} {sorted(allowed)}\n"
                    + "".join(f"# {c['name']}\n" for c in doc["config"]))), \
                patch.object(session_store, "get_session", AsyncMock(return_value={"source_branch": "trunk", "owner": "o", "repo": "r"})), \
                patch.object(repo_test_config, "get_config", AsyncMock(return_value=[
                    {"key": "Db:Conn", "source": "user"}, {"key": "SET_LATER", "source": "detected", "updated_by": "ada"},
                    {"key": "AGENT_CHOSE", "source": "ai"}, {"key": "SCANNED", "source": "detected"}])), \
                patch.object(graph, "get_app_auth", lambda _s: {"anonymous_routes": ["/", "/health"]}), \
                patch.object(git_ops, "commit_paths", commit):
            update = asyncio.run(start_file_finish_node(run, {"configurable": {"thread_id": "t"}}))  # type: ignore[arg-type]
        return update, written, commit

    update, written, commit = finish(app, None)
    routed = {**app, "routes": [{"path": "/", "method": "GET", "tier": "ui", "access": "anonymous"}], "anonymous": ["/", "/health"]}
    assert update == {} and written == [(start_file.PATH, routed), (
        start_file.WORKFLOW_PATH, "# ratifyr-managed: x\n# nextjs-flask trunk ['Db__Conn', 'SET_LATER']\n")], written
    commit.assert_awaited_once_with(None, "t", [start_file.PATH, start_file.WORKFLOW_PATH], FINISH_COMMIT_MESSAGE)
    _, written, _ = finish(routed, "name: theirs\n")
    assert written == [], "routes already written, and a person's workflow stays"
    _, written, _ = finish(routed, "# ratifyr-managed: old\n")
    assert [p for p, _ in written] == [start_file.WORKFLOW_PATH], "ratifyr's own workflow is rewritten"
    _, written, commit = finish(None, None)
    assert written == [] and commit.await_args.args[2] == [], "no start file: nothing to launch from"
    assert finish(app, None, AsyncMock(side_effect=RuntimeError("git commit failed")))[0] == {}, "never raises"
    _, written, _ = finish(routed, None, run={**state, "e2e": {"platform_config": ["AUTH_SECRET", "AzureAd__ClientId"]}})
    placeholders = [{"name": n, "required_at_startup": True, "placeholder_ok": True} for n in ("AUTH_SECRET", "AzureAd__ClientId")]
    assert written[0] == (start_file.PATH, {**routed, "config": placeholders}), written
    assert written[1][1].endswith("# AUTH_SECRET\n# AzureAd__ClientId\n"), "the workflow is rendered from the finished file"

    def refused(before_ok: bool, after_ok: list[bool], dropped: bool = True) -> tuple[Any, Any]:
        """Runs the node with the last push `before_ok` and each commit's push `after_ok`; (commit, drop) mocks."""
        push = {"ok": before_ok}
        outcomes = iter(after_ok)

        async def commit_push(*_a: Any) -> None:
            push["ok"] = next(outcomes)
        drop = AsyncMock(return_value=dropped)
        with patch.object(git_ops, "get_last_push", lambda _t: push), patch.object(git_ops, "drop_head_commit", drop), \
                patch.object(git_ops, "head_commit", AsyncMock(return_value="a" * 40)):
            _, _, commit = finish(app, None, AsyncMock(side_effect=commit_push))
        return commit, drop

    commit, drop = refused(True, [False, True])
    drop.assert_awaited_once_with(None, "t", "a" * 40, start_file.WORKFLOW_PATH)
    assert [c.args[2:] for c in commit.await_args_list] == [
        ([start_file.PATH, start_file.WORKFLOW_PATH], FINISH_COMMIT_MESSAGE), ([start_file.PATH], ROUTES_ONLY_MESSAGE)], \
        "refused only with the workflow: undone, the routes alone, saying so"
    commit, drop = refused(False, [False])
    assert drop.await_count == 0 and commit.await_count == 1, "the push before failed too: the remote, the commit stays"
    commit, drop = refused(True, [True])
    assert drop.await_count == 0 and commit.await_count == 1, "pushed: nothing to undo"
    commit, drop = refused(True, [False], dropped=False)
    assert commit.await_count == 1, "not undone: no second commit"
    with patch.object(sandbox_registry, "get", lambda _t: None):
        assert asyncio.run(start_file_finish_node(state, {"configurable": {"thread_id": "t"}})) == {}  # type: ignore[arg-type]
    print("metrics_nodes start-file finish self-check: all assertions passed")


if __name__ == "__main__":
    _demo()
    _demo_badge_line()
    _demo_start_file_measure()
    _demo_start_file_finish()
