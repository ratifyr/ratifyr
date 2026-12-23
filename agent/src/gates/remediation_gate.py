"""remediation's deterministic verify: check the claims against the scanner's own findings.

The stage reports which findings it fixed (`findings_addressed`), which packages it moved
(`dependencies_upgraded`) and what it deliberately left (`known_gaps`). Until this gate existed
nothing read any of it -- the stage's `content_field` was the summary STRING, so the other four
fields were discarded before they reached disk, and a run could claim to have fixed a critical
pre-auth RCE while changing nothing.

What is measured here, and what is not:

- **Measured.** Whether each still-ACTIONABLE finding (any severity, application code only, quality
  debt only when this pipeline introduced it -- repo_scan.to_dashboard_dict's flag) is either gone
  from a fresh scan or accounted for in `known_gaps`; whether a claimed id exists in the scan at all
  (a fabricated id is the cheapest possible way to look busy); whether the "fix" was to silence the
  scanner rather than the defect.
- **Not measured.** Whether a *reason* in `known_gaps` is a good reason. That is judgement, and this
  gate does not pretend to have it -- it forces the reason to be stated and attached to a real
  finding id, which is what makes it reviewable.
"""

from __future__ import annotations

import json
import logging
import shlex
from collections.abc import Mapping, Sequence
from typing import TYPE_CHECKING, Any

from .. import repo_files
from ..chat_model import close_session, lap_role
from ..schemas import presence_values as _presence_values
# accounted_for is re-exported for metrics_nodes.py/exit_nodes.py, both of which do
# `from .gates.remediation_gate import accounted_for` -- that keeps working unmodified since it is
# now just this import binding the same function into this module's own namespace.
from . import remediation_evaluate_checks as _rc
from .checks import Check, CheckLog
from .remediation_evaluate_checks import accounted_for, evaluate_remediation
from .suppression_checks import DIFF_CONTEXT_LINES, DIFF_LINES_FILTER

if TYPE_CHECKING:
    from ..graph import VerificationResult
    from ratifyr_report.sarif import Finding

logger = logging.getLogger(__name__)

# Stuck-fixer detection (2026-09-11, observed live thread 8242ea6d): rebuild.py's own gate reset
# a fixer session hammering the IDENTICAL scan-delta finding across laps (that gate retired with
# the Metrics Report); this gate had no equivalent until now, so a
# redraft that keeps failing on the exact same blocking reason(s) just kept retrying with the same
# (possibly confused, possibly context-poisoned) conversation until max_verify_cycles ran out. A
# plain repo file rather than GraphState: verify_remediation is a StageSpec.deterministic_verify
# callback (thread_id, content_dict, run_id, baseline_commit, provider, chat_provider) with no
# access to this stage's own prior last_verification -- provider/thread_id are the only cross-call
# handles it has. Lives under .ai-dev-workflow/ like every other pipeline artifact, swept into the
# same verify-pass persistence commit spec_ledger.py's own docstring describes.
_VERIFY_FINGERPRINT_PATH = ".ai-dev-workflow/remediation-verify-fingerprint.json"


def _reasons_fingerprint(reasons: list[str]) -> list[str]:
    """Sorted, deduplicated blocking reasons -- pure. Reasons here are built from stable finding
    metadata (id, severity, category, title, location), never a line number or timestamp, so
    (unlike rebuild.py's raw scanner-log fingerprint) no normalization is needed for two calls
    against the same real finding to compare equal."""
    return sorted(set(reasons))


def _stuck_fixer_check(reasons: list[str], raw_prior_fingerprint: str | None) -> tuple[bool, list[str]]:
    """(should_reset, fingerprint_to_persist) -- pure, the whole stuck-fixer decision in isolation
    from the file I/O around it. `raw_prior_fingerprint` is whatever _VERIFY_FINGERPRINT_PATH held
    coming in (None/empty/malformed all treated as "no prior fingerprint", never a crash)."""
    fingerprint = _reasons_fingerprint(reasons)
    try:
        prior = json.loads(raw_prior_fingerprint) if raw_prior_fingerprint else []
    except json.JSONDecodeError:
        prior = []
    should_reset = bool(fingerprint) and fingerprint == prior
    return should_reset, fingerprint

def _introduced_ids(
    findings: Sequence[Finding], baseline: dict[str, Any] | None, snapshot: Mapping[str, Any] | None,
    design_keys: frozenset[str] = frozenset(),
) -> frozenset[str] | None:
    """The finding keys this pipeline introduced, for `actionable` (A20). Pure.

    No baseline file -> None (everything counts, is_gating's own fallback). Otherwise quality debt
    keeps the baseline file's delta, while a no_auth_bypass key is inherited only through the run's
    checkpointed baseline snapshot (repo_scan.inherited_bypass_keys over the non-test bypass
    findings): the baseline file is agent-writable, so a bypass key planted there changes nothing.

    A design-static finding never counts by the baseline: `design_keys` alone names those
    (design_tokens_gate.design_finding_keys, the lines this run changed)."""
    from .. import repo_scan

    keys = frozenset(f.finding_key for f in findings)
    design = frozenset(f.finding_key for f in findings if f.rule_id in repo_scan.DESIGN_STATIC_RULES)
    if baseline is None:
        return (keys - design) | design_keys if design_keys else None
    baseline_ids = frozenset(str(f.get("id")) for f in baseline.get("findings") or [])
    bypass = [f for f in findings if repo_scan.is_bypass_rule(f.rule_id)]
    bypass_keys = frozenset(f.finding_key for f in bypass)
    inherited = repo_scan.inherited_bypass_keys(
        snapshot, [f.finding_key for f in bypass if not repo_scan.is_bypass_test_path(f.file)]
    )
    return (((keys - baseline_ids - bypass_keys) | (bypass_keys - inherited)) - design) | design_keys


async def scan_and_publish(provider: Any, thread_id: str, *, state: Mapping[str, Any] | None = None) -> dict[str, Any]:
    """Run a full scan and write it to `repo-scan-latest.json`, returning the dashboard dict.

    Shared by the pre-draft node and this gate so the stage reads and is judged against the SAME
    artifact. Before this existed nothing wrote that file ahead of remediation -- the metrics stage
    writes it afterwards, and the commit-triggered background refresh deliberately never touches
    committed artifacts -- so the prompt pointed at a file that did not exist.

    `state`: the run's graph state; its `baseline_snapshot` grades no_auth_bypass findings
    (_introduced_ids). None (no state) -> no bypass finding is inherited, no design finding gates.
    """
    from .. import metrics_nodes, repo_files, repo_scan
    from .design_tokens_gate import design_finding_keys

    gitleaks_stopwords, gitleaks_allow_paths = await repo_scan.org_gitleaks_allowlist()
    report = await repo_scan.run_repo_scan(
        provider, thread_id, profile="full",
        gitleaks_extra_stopwords=gitleaks_stopwords, gitleaks_extra_allow_paths=gitleaks_allow_paths,
    )
    # `actionable` is introduced-aware for quality categories (same split is_gating draws):
    # a brownfield repo's pre-existing lizard/jscpd debt is not this run's to explain, or the
    # fix-everything gate would demand a known_gaps line per legacy finding and deadlock in
    # 3 laps. Greenfield's pre-codegen baseline is empty, so there everything is introduced.
    # Security findings stay absolute regardless. No baseline at all -> None -> the old blunt
    # rule (everything counts), which is also is_gating's own fallback. A no_auth_bypass finding is
    # inherited only through the run's baseline snapshot (A20, _introduced_ids).
    baseline = await metrics_nodes._read_baseline(provider, thread_id)  # noqa: SLF001 -- same package
    introduced_ids = _introduced_ids(
        report.findings, baseline, (state or {}).get("baseline_snapshot"), await design_finding_keys(provider, thread_id, state),
    )
    scan = report.to_dashboard_dict(introduced_ids=introduced_ids)
    await repo_files.write_repo_file(
        provider, thread_id, repo_scan.LATEST_PATH, json.dumps(scan, indent=2, default=str) + "\n"
    )
    return scan


def failed_scanners(scan: Mapping[str, Any] | None) -> list[str]:
    """The finding-producing scanners that did not complete in a published `scan` (its summary's
    `degraded`, less the metric-only tools, which report no findings). A failed tool's silence is
    not a clean result: codescan (and repo_scan._execute_tool, for the sandbox's own tools) fails a run
    on an exit outside the tool's success codes even when a valid-looking empty report exists. Pure."""
    from .. import repo_scan

    degraded = ((scan or {}).get("summary") or {}).get("degraded") or []
    return [name for name in degraded if name not in repo_scan.METRIC_ONLY_TOOLS]


async def remediation_scan_node(state: Any, config: Any) -> dict[str, Any]:
    """Deterministic pre-draft step: publish a current scan for remediation to work from.

    No LLM. Runs immediately before `remediation_draft` so the stage's first attempt sees the real
    findings of the code that minimal-code-to-green just wrote, instead of the greenfield baseline
    (empty by construction) that every run before this one reported "zero findings" from.
    """
    from ..sandbox.factory import get_sandbox_provider

    thread_id = config["configurable"]["thread_id"]
    provider = get_sandbox_provider()
    try:
        scan = await scan_and_publish(provider, thread_id, state=state)
    except Exception:  # noqa: BLE001 -- a scan failure must not kill the run; the gate re-scans
        logger.exception("remediation pre-scan failed for thread %s", thread_id)
        return _with_handed_ids(state, None)  # nothing published: clear an earlier run's ids
    gating = sum(1 for f in scan.get("findings") or [] if f.get("gating"))
    logger.info(
        "remediation pre-scan: %d finding(s), %d gating", len(scan.get("findings") or []), gating
    )
    return _with_handed_ids(state, _finding_ids(scan))


def _finding_ids(scan: Mapping[str, Any] | None) -> set[str]:
    """The finding ids a scan holds (empty for no scan)."""
    return {str(f.get("id")) for f in (scan or {}).get("findings") or []}


def _with_handed_ids(state: Any, ids: set[str] | None) -> dict[str, Any]:
    """The `stages` update recording, as remediation's `handed_finding_ids`, the finding ids of the
    scan just published -- in graph state, which the coding agent cannot write (the published file
    it can). None: nothing was published."""
    stages = {key: dict(value) for key, value in (state.get("stages") or {}).items()}
    stages["remediation"] = {**stages.get("remediation", {}), "handed_finding_ids": None if ids is None else sorted(ids)}
    return {"stages": stages}


async def _stage_diff(provider: Any, thread_id: str, baseline_commit: str | None) -> tuple[list[str], str]:
    """(changed files, added lines) for what THIS stage did, diffed against its baseline commit.

    Not the working tree: remediation commits through `commit_all`, so by the time this gate runs
    the tree is clean and a working-tree diff would be empty -- suppression detection would then
    silently never fire, which is worse than not having it.
    """
    if baseline_commit is None:
        return [], ""
    names = await provider.exec_in_sandbox(thread_id, f"git diff --name-only {baseline_commit} -- .", runs_as="platform")
    added = await provider.exec_in_sandbox(
        thread_id, f"git diff -U{DIFF_CONTEXT_LINES} {baseline_commit} -- . | {DIFF_LINES_FILTER} || true", runs_as="platform",
    )
    changed = [line.strip() for line in str(names.stdout or "").splitlines() if line.strip()]
    return changed, str(added.stdout or "")


async def _prior_finding_ids(
    provider: Any, thread_id: str, baseline_commit: str | None, state: Mapping[str, Any] | None = None,
) -> frozenset[str] | None:
    """Finding ids of every scan this stage was handed: the scan file as committed at the stage's
    baseline, plus the ids the platform recorded in graph state when it published one -- the
    pre-draft scan (remediation_scan_node) and each earlier lap's verify scan (carried forward in
    last_verification's report). Never a later committed copy of the file: the agent can write it.

    The baseline alone is not enough. Observed live: it still held the previous ticket's scan, so a
    real gating duplication finding the draft fixed and cited read as a fabricated id, and the stage
    paid a redraft lap. `git show` rather than reading the file: by verify time the on-disk copy may
    already have been rewritten. None when none of these could be read.
    """
    from .. import repo_scan

    stage = ((state or {}).get("stages") or {}).get("remediation") or {}
    recorded = [
        stage.get("handed_finding_ids"),
        ((stage.get("last_verification") or {}).get("report") or {}).get("handed_finding_ids"),
    ]
    ids = {str(i) for found in recorded if found is not None for i in found}
    read_any = any(found is not None for found in recorded)
    prior = await _baseline_scan(provider, thread_id, baseline_commit, repo_scan.LATEST_PATH)
    if prior is not None:
        read_any = True
        ids |= _finding_ids(prior)
    return frozenset(ids) if read_any else None


async def _baseline_scan(provider: Any, thread_id: str, baseline_commit: str | None, path: str) -> dict[str, Any] | None:
    """The scan file `path` as committed at `baseline_commit` (`git show`, platform git -- never the
    agent's copy), or None when there is no baseline, no such file, or it is not a JSON object."""
    if baseline_commit is None:
        return None
    raw = await provider.exec_in_sandbox(
        thread_id, f"git show {shlex.quote(f'{baseline_commit}:{path}')} 2>/dev/null || true",
        runs_as="platform",  # the scan file as committed: platform git, never the agent's copy
    )
    try:
        prior = json.loads(str(raw.stdout or "").strip() or "null")
    except json.JSONDecodeError:
        return None
    return prior if isinstance(prior, dict) else None


# Task 13b: one line per DISTINCT rejection reason inside evaluate_remediation/verify_remediation
# below. Six, not two: content-missing and no-scan-available are each their own reason, same as
# the three concrete checks (unexplained actionable finding, fabricated claimed id, and the two
# suppression checks -- by file and by inline comment -- counted separately since they are two
# independently-triggered branches).
REMEDIATION_HARD_RULES: tuple[str, ...] = (
    "You must actually produce a report -- an absent report cannot be distinguished from a "
    "stage that never ran and is rejected outright.",
    "A repo scan must be available to verify your claims against -- if none could be taken, "
    "your claims about what you fixed cannot be checked and the stage is rejected.",
    "Every still-ACTIONABLE finding (any severity, application code, and quality debt this "
    "pipeline itself introduced) left open after you ran must be gone from a fresh scan or "
    "named in known_gaps with a REAL reason beyond the bare id -- an unexplained open finding "
    "blocks. A platform-backdoor finding (rule id containing aidw-platform.aidw-) can only be removed. "
    "A sign-in bypass finding (rule id containing aidw-platform.auth-bypass-) can never be excused in "
    "known_gaps either -- restore the sign-in check it switches off.",
    "Every id you list in findings_addressed must be a real finding id copied verbatim from "
    "the scan -- a fabricated or mistyped id is rejected.",
    "Never touch a scanner ignore/config file (.trivyignore, .gitleaksignore, gitleaks.toml, "
    "etc.) -- remediation must fix findings, never silence the scanner.",
    "Never add an inline scanner-suppression comment (nosec, noqa, trivy:ignore, "
    "gitleaks:allow, nosemgrep, semgrep-disable, eslint-disable, type: ignore, etc.) -- fix the finding "
    "instead of hiding it from the scanner.",
)


REM_CONTENT = Check(
    _rc.CHECK_CONTENT, "Remediation report present",
    "The stage must hand back a report of what it fixed and what it left. Without one there is no way "
    "to tell a finished remediation from one that never ran.", "blocking",
)
REM_SCAN = Check(
    _rc.CHECK_SCAN, "Fresh security scan available",
    "A new scan is taken after the fixes so the claims can be checked against real scanner output. "
    "If no scan can be taken, the claims can't be verified, so the stage does not pass.", "blocking",
)
REM_UNEXPLAINED = Check(
    _rc.CHECK_UNEXPLAINED, "No unexplained open findings",
    "Every actionable finding still in the fresh scan must be listed in known_gaps with a real reason. "
    "Saying a finding was fixed counts for nothing while the scanner still reports it.", "blocking",
)
REM_FABRICATED = Check(
    _rc.CHECK_FABRICATED, "Claimed fixes are real findings",
    "Every finding id the stage claims to have addressed must exist in the scan it was given or the "
    "scan taken after. An invented id is a cheap way to look busy without fixing anything.", "blocking",
    condition="always",
)
REM_IGNORE_FILES = Check(
    _rc.CHECK_IGNORE_FILES, "Scanner ignore files untouched",
    "The stage must not edit scanner ignore or config files such as .trivyignore or gitleaks.toml. "
    "That hides findings from the scanner instead of fixing the code.", "blocking",
)
REM_SUPPRESSION_COMMENTS = Check(
    _rc.CHECK_SUPPRESSION_COMMENTS, "No inline suppression comments",
    "The stage must not add comments like nosec, noqa or eslint-disable. They make the scanner "
    "look away from a line while the defect stays in place.", "blocking",
)
VERIFY_CHECKS: tuple[Check, ...] = (
    REM_CONTENT, REM_SCAN, REM_UNEXPLAINED, REM_FABRICATED, REM_IGNORE_FILES, REM_SUPPRESSION_COMMENTS,
)
_CHECK_MAP = {c.id: c for c in VERIFY_CHECKS}


def _record_checks(
    log: CheckLog, tagged: list[tuple[str, str]], ran: list[str], infra: dict[str, str], prior_ids_read: bool
) -> None:
    """One row per sub-check, in VERIFY_CHECKS order. An infra entry (the scan/diff step that
    feeds this check raised) wins over whatever was computed from the missing data; several
    reasons for one check (e.g. many open findings) join into one row."""
    for check in VERIFY_CHECKS:
        reasons = [reason for check_id, reason in tagged if check_id == check.id]
        if check.id in infra:
            log.infra(check, infra[check.id])
        elif reasons:
            log.record_tagged(_CHECK_MAP, [(check.id, "\n".join(reasons))])
        elif check.id in ran:
            log.passed(check)
        elif check is REM_FABRICATED and REM_IGNORE_FILES.id in ran and not prior_ids_read:
            log.skipped(check, "the scan this stage was handed could not be read at its baseline commit")


async def verify_remediation(
    thread_id: str, content_dict: dict[str, Any], run_id: str, baseline_commit: str | None, provider: Any,
    chat_provider: str, lap: int = 0, _audit_ran_this_lap: bool = True, *, log: CheckLog | None = None,
    state: Mapping[str, Any] | None = None,
) -> "VerificationResult":
    """The remediation stage's deterministic verify: takes a fresh scan (a failed scanner never reads as clean),
    judges the stage's addressed/known-gap claims against it, the prior scan and the stage's diff, and resets
    the draft session when the same blocking reasons repeat twice running. Records every sub-check in `log`."""
    from ..graph import VerificationResult

    log = log or CheckLog("remediation_verify", VERIFY_CHECKS)
    scan: dict[str, Any] | None = None
    prior_ids: frozenset[str] | None = None
    changed_files: list[str] = []
    added_lines = ""
    # Checks whose input has not been gathered yet; whatever is left here when the try raises is
    # recorded as infra (the check could not run), not as a content failure. Record-only: the
    # verdict below is computed exactly as before.
    unfed = [REM_SCAN, REM_FABRICATED, REM_IGNORE_FILES, REM_SUPPRESSION_COMMENTS]
    infra: dict[str, str] = {}
    try:
        # A FRESH scan, not `repo-scan-latest.json`: that file is refreshed by a background task
        # fired on commit, so reading it here races the stage's own commit and could block on
        # findings this stage already fixed. The scan is the evidence -- it has to be current.
        # A FRESH scan, republished to LATEST_PATH: a blocked retry then reads exactly what this
        # gate judged it against, rather than the pre-draft scan it has already acted on.
        fresh = await scan_and_publish(provider, thread_id, state=state)
        failed = failed_scanners(fresh)
        if failed:
            # A scanner that failed reported nothing, which reads exactly like a clean scan: the
            # stage's claims can't be checked against it. The same outcome as a scan that could not
            # be taken at all (Auth Phase 3a fix round 1) -- never a pass.
            raise RuntimeError(f"the fresh scan is incomplete: {', '.join(failed)} failed")
        scan = fresh
        unfed.remove(REM_SCAN)
        prior_ids = await _prior_finding_ids(provider, thread_id, baseline_commit, state)
        unfed.remove(REM_FABRICATED)
        changed_files, added_lines = await _stage_diff(provider, thread_id, baseline_commit)
        unfed.clear()
    except Exception as exc:  # noqa: BLE001 -- an unreadable scan must block, not crash the graph
        logger.exception("remediation gate: could not scan/diff for thread %s", thread_id)
        infra = {c.id: f"could not scan/diff: {type(exc).__name__}: {exc}" for c in unfed}

    passed, tagged, ran = _rc.evaluate_remediation_checks(content_dict, scan, changed_files, added_lines, prior_ids)
    reasons = [reason for _check_id, reason in tagged]
    _record_checks(log, tagged, ran, infra, prior_ids is not None)
    checks = [r.to_dict() for r in log.results()]
    if passed:
        # Clear any stuck-fixer marker left by a prior failing lap -- a clean pass means whatever
        # was stuck got resolved (or never existed), and a stale marker must not survive into a
        # LATER, unrelated ticket's own first verify lap on this same repo.
        try:
            await repo_files.write_repo_file(provider, thread_id, _VERIFY_FINGERPRINT_PATH, "[]\n")
        except Exception:  # noqa: BLE001 -- best-effort bookkeeping, never worth failing a pass over
            logger.warning("remediation gate: could not clear verify fingerprint", exc_info=True)
        return VerificationResult(
            passed=True,
            feedback=(
                f"remediation verified: no gating findings remain unexplained "
                f"({len(_presence_values(content_dict.get('findings_addressed')))} addressed, "
                f"{len(_presence_values(content_dict.get('known_gaps')))} documented gap(s))"
            ),
            report={
                "findings_addressed": _presence_values(content_dict.get("findings_addressed")),
                "known_gaps": _presence_values(content_dict.get("known_gaps")),
            },
            checks=checks,
        )

    logger.info("remediation gate: blocking (%d reason(s))", len(reasons))

    # Stuck-fixer detection: the SAME set of blocking reasons twice running means the last redraft
    # (or fix pass) made no dent in what actually blocks -- continuing that same conversation just
    # repeats whatever confused it the first time. Reset it so the NEXT attempt starts fresh, same
    # remedy rebuild.py's own scan-delta stall detection applies for its own gate.
    try:
        raw_prior = await repo_files.read_repo_file(provider, thread_id, _VERIFY_FINGERPRINT_PATH)
        should_reset, fingerprint = _stuck_fixer_check(reasons, raw_prior)
        if should_reset:
            logger.warning(
                "remediation gate: identical blocking reason(s) twice running for thread_id=%s -- "
                "resetting the stuck draft session",
                thread_id,
            )
            # This lap's draft key (2026-09-19 sweep): the bare "draft" label evicted nothing --
            # the draft node keys its session per lap; see chat_model.lap_role.
            await close_session(thread_id, "remediation", lap_role("draft", run_id, lap), provider=chat_provider)
        await repo_files.write_repo_file(
            provider, thread_id, _VERIFY_FINGERPRINT_PATH, json.dumps(fingerprint, indent=2) + "\n"
        )
    except Exception:  # noqa: BLE001 -- best-effort bookkeeping; a failure here must not mask the real rejection
        logger.warning("remediation gate: stuck-fixer check failed", exc_info=True)

    return VerificationResult(
        passed=False,
        feedback=(
            "Remediation is not complete. Each item below is either a finding that is STILL gating "
            "and unexplained, a claimed fix that does not correspond to a real finding, or an "
            "attempt to silence a scanner. Fix the code, or put the finding in `known_gaps` with "
            "its real reason (an honest gap is a valid outcome; an unexplained one is not):\n"
            + "\n".join(f"- {reason}" for reason in reasons)
        ),
        report={
            "blocking_reasons": reasons,
            # This lap's scan is republished to the file the redraft reads: the next lap was handed
            # it too (_prior_finding_ids reads this back).
            **({} if prior_ids is None and scan is None else
               {"handed_finding_ids": sorted(set(prior_ids or ()) | _finding_ids(scan))}),
        },
        checks=checks,
    )


def _demo() -> None:
    """`cd agent && uv run python -m src.gates.remediation_gate`."""
    # evaluate_remediation is the sandbox leaf's (remediation_evaluate_checks): its own self-check holds every
    # case of the unexplained, fabricated, suppressed and presence-list rules -- run here, never restated.
    _rc._demo()

    _: Any
    check: Any
    raw: Any

    def _s03_hard_rules() -> None:
        """Self-check part 3: REMEDIATION_HARD_RULES names one line per real rejection branch."""
        # Task 13b: REMEDIATION_HARD_RULES -- one line per real rejection branch in
        # evaluate_remediation/verify_remediation (see the constant's own comment for the count
        # breakdown).
        assert len(REMEDIATION_HARD_RULES) == 6, len(REMEDIATION_HARD_RULES)
        assert all(isinstance(r, str) and r.strip() for r in REMEDIATION_HARD_RULES)
        # Phase 2: the model is told up front that neither platform pack can be excused in known_gaps.
        assert any("aidw-platform.aidw-" in r and "aidw-platform.auth-bypass-" in r for r in REMEDIATION_HARD_RULES)

    def _s04_stuck_fixer() -> None:
        """Self-check part 4: the stuck-fixer decision -- fingerprints, and no reset on a first failure."""
        nonlocal _, raw
        # _stuck_fixer_check (2026-09-11 fix): pure decision logic, isolated from the file I/O around it.
        assert _reasons_fingerprint(["b", "a", "a"]) == ["a", "b"], "sorted, deduplicated"
        # No prior fingerprint (fresh repo, first-ever failure, or a malformed/absent file) -- never
        # resets on a first failure, whatever the raw value looks like.
        for raw in (None, "", "not json", "[]"):
            should_reset, fp = _stuck_fixer_check(["r1"], raw)
            assert not should_reset and fp == ["r1"], (raw, should_reset, fp)
        # Identical reasons twice running -- resets.
        should_reset, fp = _stuck_fixer_check(["r1", "r2"], json.dumps(["r1", "r2"]))
        assert should_reset and fp == ["r1", "r2"]
        # A genuinely DIFFERENT set (even one changed reason) -- progress was made, never resets.
        should_reset, _ = _stuck_fixer_check(["r1", "r3"], json.dumps(["r1", "r2"]))
        assert not should_reset
        # A verify that CLEARED (empty reasons) is never "stuck" -- vacuously equal empty lists must
        # not trigger a reset (there is nothing to be stuck ON).
        should_reset, fp = _stuck_fixer_check([], json.dumps([]))
        assert not should_reset and fp == []

    def _s05_verify_end_to_end() -> None:
        """Self-check part 5: verify_remediation end to end -- the same blocking reason twice resets the draft
        session, a first failure does not, and a failed or degraded scan never passes."""
        nonlocal check
        # verify_remediation end to end: the SAME single blocking reason on two consecutive calls
        # against the SAME thread must reset the draft session; a first-time failure must not.
        import asyncio

        class _FakeVerifyProvider:
            """Minimal exec_in_sandbox stub -- verify_remediation's own scan/diff helpers only ever
            `cat`/`git diff`/`git show` through it; every unmatched command reads as empty/failed,
            matching a repo with no baseline_commit (both callers already handle that case)."""

            async def exec_in_sandbox(self, _thread_id: str, _command: str, **_kw: object):  # noqa: ANN201
                """Fails every command with no output."""
                class _R:
                    """A failed, empty ExecResult."""
                    ok = False
                    stdout = ""
                    stderr = ""

                return _R()

        fake_files: dict[str, str] = {}

        async def _fake_read(_provider: Any, _thread_id: str, path: str) -> str | None:
            """Stand-in for repo_files.read_repo_file over the in-memory files."""
            return fake_files.get(path)

        async def _fake_write(_provider: Any, _thread_id: str, path: str, content: str) -> None:
            """Stand-in for repo_files.write_repo_file over the in-memory files."""
            fake_files[path] = content

        close_calls: list[tuple[str, str, str]] = []

        async def _fake_close_session(thread_id: str, stage: str, role: str, *, provider: str) -> None:
            """Stand-in for chat_model.close_session: records which session was closed."""
            close_calls.append((thread_id, stage, role))

        scan_kwargs: list[dict[str, Any]] = []

        async def _fake_scan_and_publish(_provider: Any, _thread_id: str, **_k: Any) -> dict[str, Any]:
            """Stand-in for scan_and_publish: one gating finding nothing addresses, so every call blocks the same way."""
            # One gating finding, never addressed/gapped -- the SAME real blocking reason every call.
            scan_kwargs.append(_k)
            return {"findings": [{
                "id": "stuck123", "gating": True, "actionable": True, "severity": "medium",
                "category": "vulnerability", "title": "stuck finding", "location": {"path": "x.ts"},
            }]}

        global scan_and_publish, close_session
        original_scan_and_publish = scan_and_publish
        original_close_session = close_session
        original_read_repo_file = repo_files.read_repo_file
        original_write_repo_file = repo_files.write_repo_file
        scan_and_publish = _fake_scan_and_publish  # type: ignore[assignment]
        close_session = _fake_close_session  # type: ignore[assignment]
        repo_files.read_repo_file = _fake_read  # type: ignore[assignment]
        repo_files.write_repo_file = _fake_write  # type: ignore[assignment]
        def _s05_degraded_scans() -> None:
            """Self-check part 5, continued: a fresh scan whose finding-producing scanner failed is no scan to judge
            against (infra rows, never a pass); a failed metric-only tool changes nothing."""
            global scan_and_publish
            nonlocal rows
            # Fix round 1: a fresh scan in which a finding-producing scanner FAILED (osv-scanner's exit
            # 127 used to read as a clean, empty scan) is no scan to judge against -- the same verdict
            # and infra rows as a scan that raised, never a pass, even with every finding explained. A
            # failed metric-only tool (syft: no findings to hide) changes nothing.
            async def _degraded_scan(_provider: Any, _thread_id: str, **_k: Any) -> dict[str, Any]:
                """Stand-in scan with no findings but degraded tools."""
                return {"findings": [], "summary": {"degraded": degraded_now}}

            scan_and_publish = _degraded_scan  # type: ignore[assignment]
            degraded_now = ["osv-scanner", "syft"]
            partial = asyncio.run(verify_remediation("t-rem-partial", {"known_gaps": []}, "r6", None, _FakeVerifyProvider(), "claude"))
            assert not partial.passed and "no repo scan" in partial.feedback, partial
            rows = {r["id"]: r for r in partial.checks}
            assert rows[REM_SCAN.id]["status"] == "infra" and "osv-scanner failed" in rows[REM_SCAN.id]["detail"], rows
            assert "syft" not in rows[REM_SCAN.id]["detail"], "metric-only tools are not named"
            degraded_now = ["syft"]
            assert asyncio.run(verify_remediation("t-rem-partial", {"known_gaps": []}, "r7", None, _FakeVerifyProvider(), "claude")).passed
            assert failed_scanners({"summary": {"degraded": ["semgrep", "scc", "git-churn"]}}) == ["semgrep"]
            assert failed_scanners(None) == [] and failed_scanners({"findings": []}) == []
            scan_and_publish = _raising_scan  # type: ignore[assignment]

        try:
            content = {"findings_addressed": [], "known_gaps": []}
            first = asyncio.run(verify_remediation(
                "t-remediation-selfcheck", content, "r1", None, _FakeVerifyProvider(), "claude",
            ))
            assert not first.passed
            assert close_calls == [], "must never reset on a FIRST failure"

            second = asyncio.run(verify_remediation(
                "t-remediation-selfcheck", content, "r2", None, _FakeVerifyProvider(), "claude",
            ))
            assert not second.passed
            # "draft-r2-0" (chat_model.lap_role), not the bare "draft" -- until 2026-09-19 this
            # asserted the bare label, which the fix below made wrong on purpose: a close_session call
            # for a role nothing populates is a silent no-op, exactly the bug this reset exists to fix
            # (see lap_role's own docstring).
            assert close_calls == [("t-remediation-selfcheck", "remediation", "draft-r2-0")], (
                f"the identical reason twice running must reset the draft session exactly once, got {close_calls}"
            )
            # Per-sub-check rows: no baseline commit -> fabrication skipped, not passed.
            assert [(r["id"], r["status"]) for r in second.checks] == [
                (REM_CONTENT.id, "passed"), (REM_SCAN.id, "passed"), (REM_UNEXPLAINED.id, "failed"),
                (REM_FABRICATED.id, "skipped"), (REM_IGNORE_FILES.id, "passed"),
                (REM_SUPPRESSION_COMMENTS.id, "passed"),
            ], second.checks
            assert "stuck123" in second.checks[2]["detail"]
            # This lap's republished scan is handed to the next lap, recorded where the agent can't write.
            assert second.report["handed_finding_ids"] == ["stuck123"], second.report

            gapped = asyncio.run(verify_remediation(
                "t-remediation-selfcheck", {"known_gaps": ["stuck123: upstream has no fix yet, tracked"]},
                "r3", None, _FakeVerifyProvider(), "claude",
            ))
            assert gapped.passed and {r["status"] for r in gapped.checks} == {"passed", "skipped"}, gapped.checks
            # A20: the gate grades against the run's state (its baseline snapshot), passed to the scan.
            run_state = {"baseline_snapshot": {"greenfield": False, "bypass_counts": {"K": 1}}}
            asyncio.run(verify_remediation("t-rem-state", content, "r3", None, _FakeVerifyProvider(), "claude", state=run_state))
            assert scan_kwargs[-1] == {"state": run_state}, scan_kwargs

            # A scan that raises: verdict/feedback exactly as before (blocks on "no repo scan"), but
            # every check the scan/diff would have fed is recorded infra with the exception, not failed.
            async def _raising_scan(_provider: Any, _thread_id: str, **_k: Any) -> dict[str, Any]:
                """Stand-in scan that raises, as when the sandbox is gone."""
                raise RuntimeError("sandbox gone")

            scan_and_publish = _raising_scan  # type: ignore[assignment]
            broken = asyncio.run(verify_remediation("t-rem-infra", content, "r4", None, _FakeVerifyProvider(), "claude"))
            assert not broken.passed and "no repo scan" in broken.feedback
            assert broken.report == {"blocking_reasons": [evaluate_remediation(content, None)[1][0]]}, broken.report
            rows = {r["id"]: r for r in broken.checks}
            assert rows[REM_CONTENT.id]["status"] == "passed" and REM_UNEXPLAINED.id not in rows, rows
            for check in (REM_SCAN, REM_FABRICATED, REM_IGNORE_FILES, REM_SUPPRESSION_COMMENTS):
                assert rows[check.id]["status"] == "infra" and "sandbox gone" in rows[check.id]["detail"], rows
            _s05_degraded_scans()

            # Caller-supplied log collects the same rows.
            shared = CheckLog("remediation_verify", VERIFY_CHECKS, strict=True)
            asyncio.run(verify_remediation("t-rem-infra", None, "r5", None, _FakeVerifyProvider(), "claude", log=shared))
            assert [(r.id, r.status) for r in shared.results()] == [(REM_CONTENT.id, "failed")] + [
                (c.id, "infra") for c in (REM_SCAN, REM_FABRICATED, REM_IGNORE_FILES, REM_SUPPRESSION_COMMENTS)
            ], shared.results()
        finally:
            scan_and_publish = original_scan_and_publish
            close_session = original_close_session
            repo_files.read_repo_file = original_read_repo_file
            repo_files.write_repo_file = original_write_repo_file

    def _s06_delta() -> None:
        """Self-check part 6: the delta remediation grades against -- quality debt from the baseline file, bypass
        findings only from the run's baseline snapshot."""
        nonlocal raw
        # A20: the delta remediation grades against. Quality debt keeps the baseline file's delta; a
        # no_auth_bypass finding is inherited only through the run's baseline snapshot (bypass_counts),
        # never through the agent-writable baseline file -- a key planted there changes nothing.
        from ratifyr_report.sarif import Finding

        bypass_k = Finding(finding_key="K", tool="semgrep", severity="high", raw_severity="ERROR",
                           rule_id="opt.aidw.semgrep-rules.aidw-platform.auth-bypass-token-validation-off-dotnet",
                           file="apps/api/Program.cs", line=3, message="m", category="sast", title="t")
        quality_q = Finding(finding_key="Q", tool="lizard", severity="medium", raw_severity="m", rule_id="r.q",
                            file="apps/api/Q.cs", line=1, message="m", category="maintainability", title="q")
        planted = {"findings": [{"id": "K"}, {"id": "Q"}]}
        assert _introduced_ids([bypass_k, quality_q], planted, {"greenfield": False, "bypass_counts": {}}) == {"K"}
        inherited_once = {"greenfield": False, "bypass_counts": {"K": 1}}
        assert _introduced_ids([bypass_k, quality_q], planted, inherited_once) == frozenset()
        assert _introduced_ids([bypass_k, bypass_k, quality_q], planted, inherited_once) == {"K"}, "seen more often now"
        assert _introduced_ids([bypass_k, quality_q], None, inherited_once) is None, "no baseline file: today's rule"

        # Design-static findings: whole-tree from the repo-scan tools, gating by changed line alone -- never
        # through a baseline that predates design/tokens.css. The real scan path, over a fake sandbox.
        import asyncio
        import base64
        import shlex

        from codescan import design_static_checks as dsc

        from .. import repo_design_settings as rds, repo_scan
        from ..sandbox.provider import ExecResult

        md = "---\ncolors:\n  primary: '#b8422e'\n---\n# Brand\n"
        tokens = rds.render_tokens_css(rds.parse_design_md(md), {})
        tree = {"design/tokens.css": tokens, "app/legacy.css": ".a { color: red; }\n.b { width: 600px; }\n",
                "app/touched.css": ".c { color: tan; }\n.d { color: blue; }\n", "app/new.css": ".e { color: teal; }\n"}

        class _Sandbox:
            """Fake sandbox answering the stage's diff and untracked list, and base64 reads from the canned tree."""
            def __init__(self, diff: str = "", untracked: tuple[str, ...] = ()) -> None:
                """A sandbox whose diff and untracked files are these."""
                self.diff, self.untracked = diff, untracked

            async def exec_in_sandbox(self, _t: str, command: str, **_kw: Any) -> ExecResult:
                """Answers the diff listing, or the requested files' contents base64-encoded (':!' for a missing one)."""
                if "base64 -w0" not in command:
                    return ExecResult(0, self.diff + "\n#untracked\n" + "".join(f"{u}\n" for u in self.untracked), "")
                paths = shlex.split(command.split("for f in ", 1)[1].split("; do ", 1)[0])
                return ExecResult(0, "".join(":" + base64.b64encode(tree[p].encode()).decode() + "\n" if p in tree else ":!\n" for p in paths), "")

        raw = json.dumps(dsc.run_check_hook({"files": tree, "changed": None, "tokens_css": tokens}))
        whole = [f for rule in repo_scan.DESIGN_STATIC_RULES for f in repo_scan.parse_design_static(rule, raw)[0]]
        assert len(whole) == 5, whole
        run = {"app_scan": {"candidates": [{"app_class": "web"}]}, "run_baseline_commit": "a" * 40,
               "design": {"content": md, "errors": [], "materialized": {"assets": {}}}}
        hunk = "diff --git a/app/touched.css b/app/touched.css\n--- a/app/touched.css\n+++ b/app/touched.css\n@@ -2,0 +2 @@\n+x"

        def gating(box: _Sandbox, state: Any, baseline: dict[str, Any] | None = None) -> list[tuple[str, int | None]]:
            """(file, line) of every finding that gates under this state and baseline."""
            from .design_tokens_gate import design_finding_keys

            keys = asyncio.run(design_finding_keys(box, "t", state))  # type: ignore[arg-type]
            introduced = _introduced_ids(whole, baseline, None, keys)
            return sorted((f.file, f.line) for f in whole if repo_scan.is_gating(f, severity_floor="info", introduced_ids=introduced))

        # An empty baseline is the live case: it predates tokens.css, so every legacy color reads as new.
        for baseline in ({"findings": []}, None):
            assert gating(_Sandbox(), run, baseline) == [], "an untouched legacy file gates nothing"
            assert gating(_Sandbox(hunk), run, baseline) == [("app/touched.css", 2)], "a changed line gates, its neighbor does not"
            assert gating(_Sandbox(hunk, ("app/new.css",)), run, baseline) == [("app/new.css", 1), ("app/touched.css", 2)], "an untracked file, whole"
            assert gating(_Sandbox(hunk, ("app/new.css",)), {k: v for k, v in run.items() if k != "design"}, baseline) == [], "a run with no `design` key"
            assert gating(_Sandbox(hunk, ("app/new.css",)), {k: v for k, v in run.items() if k != "app_scan"}, baseline) == [], "a non-UI repo"
            assert gating(_Sandbox(hunk), None, baseline) == [], "no state"
        other = [bypass_k, quality_q, *whole]
        assert _introduced_ids(other, None, None, frozenset()) is None, "no baseline, nothing owned: the old rule for the rest"
        named = _introduced_ids(other, None, None, frozenset({whole[0].finding_key}))
        assert named == {"K", "Q", whole[0].finding_key}, "no baseline: the rest still all count"
        import inspect as _inspect

        assert "await design_finding_keys(provider, thread_id, state)" in _inspect.getsource(scan_and_publish)

    def _s07_checks_and_baseline_ids() -> None:
        """Self-check part 7: every declared check is fed by the helper, and prior finding ids come from the
        committed baseline through platform git."""
        nonlocal check
        # Every declared Check is fed by the helper: its id constant is appended to `ran` or tagged on a
        # reason inside evaluate_remediation_checks (source scan, so a dropped branch fails here). The
        # scan covers the module-level functions it calls by bare name too -- a check's tagging may
        # live in one of them -- and counts code references only, never a docstring or comment.
        import ast
        import inspect
        import textwrap
        from collections import Counter

        def _helper_code_refs() -> Counter[str]:
            """Every bare name evaluate_remediation_checks and its bare-name-called _rc functions use in code."""
            helper_tree = ast.parse(textwrap.dedent(inspect.getsource(_rc.evaluate_remediation_checks)))
            callees = sorted({
                node.func.id for node in ast.walk(helper_tree)
                if isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
                and getattr(getattr(_rc, node.func.id, None), "__module__", None) == _rc.__name__
            })
            trees = [helper_tree, *(ast.parse(textwrap.dedent(inspect.getsource(getattr(_rc, c)))) for c in callees)]
            return Counter(node.id for tree in trees for node in ast.walk(tree) if isinstance(node, ast.Name))

        code_refs = _helper_code_refs()
        for check in VERIFY_CHECKS:
            name = next(k for k, v in vars(_rc).items() if k.startswith("CHECK_") and v == check.id)
            assert code_refs[name] >= 2, f"{check.id} is declared but never tagged/ran by the helper"
        assert set(_CHECK_MAP) == {v for k, v in vars(_rc).items() if k.startswith("CHECK_")}

        # The ids this stage was handed: the baseline's scan file plus what the platform recorded in
        # state when it published one -- the stage's own pre-draft scan (live: the baseline held the
        # previous ticket's scan, and a fixed duplication finding read as fabricated) and an earlier
        # lap's verify scan. Never a later committed copy of the file, which the agent can write.
        import asyncio
        from types import SimpleNamespace

        # draft1 is the draft's commit of the file, with an id the agent wrote into it: never read.
        versions = {"base0": {"findings": [{"id": "old111"}]}, "draft1": {"findings": [{"id": "dup778"}, {"id": "fake999"}]}}
        shown: list[str] = []

        class _Git:
            """Fake sandbox serving committed files for `git show <commit>:<path>`, required to run as platform."""
            async def exec_in_sandbox(self, _t: str, command: str, **_kw: object) -> SimpleNamespace:
                """Asserts the platform user, records the command, and answers that commit's canned file."""
                assert _kw.get("runs_as") == "platform", (command, _kw)  # the committed copy, platform git
                shown.append(command)
                commit = command.split()[2].strip("'").split(":")[0]
                return SimpleNamespace(stdout=json.dumps(versions[commit]) if commit in versions else "")

        async def _published(_provider: Any, _thread_id: str, **_k: Any) -> dict[str, Any]:
            """Stand-in for scan_and_publish: one finding."""
            return {"findings": [{"id": "dup778"}]}

        import sys
        from unittest.mock import patch

        from ..sandbox import factory as sandbox_factory

        with patch.object(sys.modules[__name__], "scan_and_publish", _published), \
                patch.object(sandbox_factory, "get_sandbox_provider", lambda: None):
            recorded = asyncio.run(remediation_scan_node({"stages": {"remediation": {"status": "drafting"}}}, {"configurable": {"thread_id": "t"}}))
        assert recorded == {"stages": {"remediation": {"status": "drafting", "handed_finding_ids": ["dup778"]}}}, recorded
        handed = asyncio.run(_prior_finding_ids(_Git(), "t", "base0", recorded))
        assert handed == frozenset({"old111", "dup778"}) and shown == ["git show base0:.ai-dev-workflow/repo-scan-latest.json 2>/dev/null || true"], (handed, shown)
        lap2 = {"stages": {"remediation": {"handed_finding_ids": ["dup778"], "last_verification": {"report": {"handed_finding_ids": ["lap1x"]}}}}}
        assert asyncio.run(_prior_finding_ids(_Git(), "t", None, lap2)) == frozenset({"dup778", "lap1x"})
        assert asyncio.run(_prior_finding_ids(_Git(), "t", None)) is None
        assert asyncio.run(_prior_finding_ids(_Git(), "t", None, {"stages": {"remediation": {"handed_finding_ids": None}}})) is None
        assert evaluate_remediation({"findings_addressed": ["dup778"], "known_gaps": []}, {"findings": []},
                                    prior_ids=frozenset({"old111", "dup778"}))[0]

    _s03_hard_rules()
    _s04_stuck_fixer()
    _s05_verify_end_to_end()
    _s06_delta()
    _s07_checks_and_baseline_ids()

    print("remediation_gate self-check: all assertions passed")


if __name__ == "__main__":
    _demo()
