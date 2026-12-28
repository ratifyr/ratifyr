"""Code Health (spec §5.1): one measurement of one committed SHA, shared by both report scopes.

`extract_commit` writes the commit's tracked files into a temp dir inside the sandbox -- raw objects
via `git cat-file --batch`, each checked against its id (R154), never `git archive` or a checkout, which honour a
committed `.gitattributes` export-ignore/export-subst and `.git/config` filter drivers (auth spec
T3) -- then strips it to the application tree (repo_scan.is_non_application_path's root/.gitignore
rule, plus the platform's derived files: platform_written_paths) and deletes the repo files a scanner
would read as its own config where no flag overrides them. The platform rule pack's own pass
(repo_scan's `semgrep-platform`, R119) scans the commit's UNFILTERED tree instead, hard-linked
beside the extraction before anything is dropped. `compute_code_health` scans that tree
once per (sha, toolchain digest, settings digest), caches the section in dbo.code_health_cache
and returns it: the category, the findings behind it and the gating findings for exit criterion 1
all come from the same scan, so the gate and the score always agree.

The section is cached only when no tool was degraded, so a transient failure never pins a commit.
Advisory data in a cached section is as of its first scan (spec §12).

Who wrote a row doesn't partition the cache (Auth Phase 3a, R13 / ruling P23): a run's row and the
light job's are one row. That holds because neither scope can bend the scan. The scanners run in a
scan box (sandbox/scan_box.py) started from the pinned scan image, on a read-only copy of the
extraction; the toolchain digest is the image's own word on its scanners (`codescan tools` and
`codescan version`, in a probe box of the same image: repo_scan.toolchain_lines), with the image's
rule packs, the vulnerability data the box reads and the eslint config hashed beside it
(_platform_data_line). And a section is cached only from an exclusive scan (agent_sweep.exclusive):
no agent exec runs from the sweep before the extraction until the box holds its copy -- after that
nothing in the sandbox can reach what the box scans.
"""

from __future__ import annotations

import contextlib
import hashlib
import json
import logging
import posixpath
import re
import shlex
import tempfile
from collections.abc import Iterable, Mapping
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace
from typing import Any

from codescan import settings as codescan_settings
from ratifyr_report import report_text
from ratifyr_report.badges import score_badge, status_badge, write_badges

from . import agent_sweep, code_health_cache, config, repo_scan, repo_scan_policy, report_scores
from ratifyr_report.redaction import redact_text
from ratifyr_report.sarif import Finding
# The top-issue line and its caps are codescan's (its report's Code Health section shows the same lines).
from codescan.scores import ISSUE_CHARS, TOP_ISSUES, issue_text as _issue_text

logger = logging.getLogger(__name__)


# Where extractions live inside the sandbox: outside the repo, so nothing here can be committed.
# A code constant, not a setting -- nothing an operator would tune (contract §T4). Under the
# platform's own /workspace/scratch (Auth Phase 3a, R3), never /tmp, where the agent could
# pre-create or link the name: /workspace is vscode's (0755), and extract_commit makes both levels
# vscode-owned, setgid aidw, 2755 -- the agent-run scanners read the extraction but can't write it;
# only the scan's own output dirs are group-writable (repo_scan.run_repo_scan's root mode).
EXTRACT_ROOT = "/workspace/scratch/code-health"


# Bump on any change to how a section is computed or shaped: it is part of the settings digest, so
# a new version never reuses an old cached section.
SECTION_VERSION = 12  # 2: repo .gitleaksignore and trivy secret config dropped; jscpd and interrogate repo config ignored
# 3: the platform's own root files (platform_written_paths) dropped
# 4: only the derived traceability matrix dropped -- CHANGELOG.md/APPROVALS.md scanned again
# 5: the platform rule pack's own pass over the unfiltered tree (Task 0c, R119); replace objects ignored,
#    every object hash-checked against its id (R154)
# 6: the no_auth_bypass pack (gating bypass findings, kept on any non-test path); _platform_data_line
#    hashes the movable SEMGREP_RULES_DIR, not PLATFORM_RULES_DIR, so a pack-only change needs this bump
# 7: Auth Phase 3a (R13, P23): rows are shared across scopes, so only a scan behind the agent boundary
#    may serve one. Before 3a the scanners ran as the same user as the repo's code, found on a PATH
#    that code could write, while its processes could still be running. The toolchain digest didn't
#    change, so without this bump those rows would still be served.
# 8: the section carries `scoped` rows (the per-repository scan policy, repo_scan_policy.py), and the
#    sonarjs code-smell rules (repo_scan.SONARJS_MAINTAINABILITY_RULES) grade as maintainability, not
#    security -- the same findings now score differently, so an older cached section must not be served.
# 9: semgrep's general pass runs with a fixed per-rule timeout and --timeout-threshold 0
#    (SEMGREP_RULE_TIMEOUT_SECONDS): sections scanned under semgrep's 5 s default may have dropped matches.
# 10: jscpd reads C# (its format is `csharp`; the old `c-sharp` matched nothing), so a .NET repository's
#    duplication was unmeasured before
# 11: the section carries vulnerability_data_as_of, and its OSV listing follows the scan-data volume
# 12: the scanners are ratifyr/images' codescan and scanbase builds; the general semgrep pass runs
#    codescan's rule packs only (the platform pack, which it also loaded before, is the platform pass's)

_SHA_RE = re.compile(r"[0-9a-f]{40}(?:[0-9a-f]{24})?")

# Every config value the Code Health computation reads (repo_scan's parsers, health_score,
# is_gating, report_scores.code_health_category). Names only -- values are read live, per call.
_SETTINGS_READ: tuple[str, ...] = (
    "SECURITY_SEVERITY_FLOOR", "MIN_SECURITY_COVERAGE", "LIZARD_MAX_CCN", "LIZARD_HIGH_CCN",
    "MAX_DUPLICATION_PERCENT", "DOC_COVERAGE_MIN_PERCENT", "AIDW_DEV_DEPENDENCY_GROUPS",
    *(f"HEALTH_WEIGHT_{name.upper()}" for name in repo_scan.HEALTH_DIMENSION_NAMES),
)

# Repo files a scanner reads on its own and no flag overrides at the pinned versions (checkov 3.3.16
# applies .checkov.yaml even with --config-file; .gitignore steers lizard, jscpd, osv-scanner and
# scc; .semgrepignore steers semgrep and is replaced below; gitleaks 8.30.1 loads <source>/.gitleaksignore
# despite `-i /dev/null`; trivy 0.74.0 reads ./trivy-secret.yaml and `--secret-config /dev/null` exits 1).
# The other tools' repo config is neutralized by flags in repo_scan's commands.
_SCANNER_CONFIG_FILES: tuple[str, ...] = (
    ".gitignore", ".semgrepignore", ".checkov.yaml", ".checkov.yml", "whitelizard.txt", ".jscpd.json",
    ".gitleaksignore", "trivy-secret.yaml",
)

# Replaces both the repo's .semgrepignore and semgrep's built-in default, which skips vendor/,
# build/ and dist/ at any depth (verified at 1.175.0). Test and minified paths stay skipped, as today.
_PLATFORM_SEMGREPIGNORE = "/agent-work/\ntest/\ntests/\n*_test.go\n*.min.js\n"

# Runs inside the sandbox under `python3 -I -c`, cwd = the live repo: regular files only (no symlinks,
# no submodules, no exec bits), raw blobs (no filters). Prints the written paths, one per line.
# Isolated mode (fix round 2): a plain `-c` puts the cwd first on sys.path, so a hashlib.py or
# subprocess.py the agent planted at the repo root would be imported instead of the stdlib and could
# vouch for any object; -I never reads the cwd, PYTHON* env vars or the user site.
# R154: it reads the commit's own objects, never a replacement (`--no-replace-objects` here,
# GIT_NO_REPLACE_OBJECTS=1 in extract_commit), so a `git replace <seam blob> <clean blob>` can't show
# the scanners a clean file while the push sends the real one. And it checks every object it reads
# -- the commit, each tree, each blob -- against its id, walking the trees itself through
# `cat-file --batch` (fix round 1): the agent owns .git/objects, git serves a loose object without
# re-hashing it, and `ls-tree -r` doesn't re-hash a subtree, so a rewritten blob would read as clean
# text and a rewritten subtree could drop an entry, while the remote keeps the real ones. A mismatch
# exits 1 ("object does not match its id"), so extract_commit raises. It fails closed the same way
# (before writing any file) on a path it can't write or list faithfully: not UTF-8, a newline, an
# empty segment. Only `.`, `..` and `.git` segments, which no checkout writes, are skipped. Modes
# as git canonicalizes them: any regular-file mode is a file, symlinks and gitlinks are skipped.
_EXTRACT_SCRIPT = '''
import hashlib, os, subprocess, sys
sha, dest = sys.argv[1], sys.argv[2]
git = ["git", "--no-replace-objects", "-c", "core.hooksPath=/dev/null"]
algo, oid_len = ("sha1", 20) if len(sha) == 40 else ("sha256", 32)
cat = subprocess.Popen(git + ["cat-file", "--batch"], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)


def read(oid, kind):
    cat.stdin.write(oid + b"\\n")
    cat.stdin.flush()
    header = cat.stdout.readline().split()
    if len(header) != 3 or header[1] != kind:
        sys.exit(f"cannot read {kind.decode()} {oid.decode()}")
    size = int(header[2])
    data = cat.stdout.read(size)
    cat.stdout.read(1)
    digest = hashlib.new(algo)
    digest.update(b"%s %d\\0" % (kind, size))
    digest.update(data)
    if digest.hexdigest().encode() != oid:
        sys.exit(f"object does not match its id: {oid.decode()}")
    return data


files = []


def walk(oid, prefix):  # git's tree order, as ls-tree -r lists it
    data, i = read(oid, b"tree"), 0
    while i < len(data):
        space = data.index(b" ", i)
        nul = data.index(b"\\0", space)
        mode, name = int(data[i:space], 8) & 0o170000, data[space + 1:nul]
        child, i = data[nul + 1:nul + 1 + oid_len].hex().encode(), nul + 1 + oid_len
        if mode == 0o040000:
            walk(child, prefix + name + b"/")
        elif mode == 0o100000:
            files.append((prefix + name, child))


commit = read(sha.encode(), b"commit")
if not commit.startswith(b"tree "):
    sys.exit(f"cannot read commit {sha}: no tree")
walk(commit[5:5 + len(sha)], b"")
entries = []
for raw, oid in files:
    try:
        path = raw.decode("utf-8")
    except UnicodeDecodeError:
        sys.exit(f"unsafe path in commit (not UTF-8): {raw!r}")
    if "\\n" in path or "" in path.split("/"):
        sys.exit(f"unsafe path in commit: {path!r}")
    if any(p in (".", "..") or p.lower() == ".git" for p in path.split("/")):
        continue
    entries.append((path, oid))
for path, oid in entries:
    data = read(oid, b"blob")
    target = os.path.join(dest, path)
    os.makedirs(os.path.dirname(target), exist_ok=True)
    with open(target, "wb") as fh:
        fh.write(data)
cat.stdin.close()
cat.wait()
print("\\n".join(p for p, _ in entries))
'''


def platform_written_paths() -> tuple[str, ...]:
    """The repo paths outside .ai-dev-workflow/ (already non-application) that the platform writes
    and whose whole content is DERIVED from what is scanned or non-application anyway -- so no
    scanner finding there is the app's, and both the Code Health extraction and the live-tree scan
    (repo_scan.drop_platform_written) skip them. Today only the traceability matrix: AC and plan
    text from .ai-dev-workflow/, test names from the (scanned) test files, file paths -- gitleaks
    read a table row as generic-api-key. Not CHANGELOG.md or APPROVALS.md: they hold original text
    the coding agent can also write, so a secret pasted there must still be found. Read from the
    writer's own constant; a local import, since that module imports back here (heavy)."""
    from .metrics_nodes import TRACEABILITY_MATRIX_PATH
    return (TRACEABILITY_MATRIX_PATH,)


def _extract_dir(sha: str) -> str:
    """The sandbox directory a commit's tree is extracted into for scanning."""
    return f"{EXTRACT_ROOT}/{sha}"


def _check_sha(sha: str) -> None:
    """Raises ValueError unless `sha` is a full 40- or 64-hex commit id."""
    if not isinstance(sha, str) or not _SHA_RE.fullmatch(sha):
        raise ValueError(f"code health: not a full commit SHA: {sha!r}")


async def _run(provider: Any, thread_id: str, command: str, stdin: bytes | None = None) -> Any:
    """A platform exec (Auth Phase 3a, R2/R3): the extraction reads repo.git through the pinned git
    dir and writes the platform's own scratch; the data probe hashes root-owned image files. Paths
    that come from the commit ride `stdin`, never the command (R2's refusals match command text)."""
    return await provider.exec_in_sandbox(
        thread_id, repo_scan.tool_shell(command), runs_as="platform", stdin=stdin,
        timeout_seconds=config.REPO_SCAN_TOOL_TIMEOUT_SECONDS,
    )


async def extract_commit(provider: Any, thread_id: str, sha: str) -> str:
    """Writes `sha`'s application tree to EXTRACT_ROOT/<sha> in the sandbox and returns that dir.
    Raises ValueError on a malformed SHA and RuntimeError when the commit cannot be read (no such
    commit, a repo with no commits, not a git repo), holds an object that doesn't match its id, or
    tracks a path the extraction can't write or list faithfully (not UTF-8, a newline, an empty
    segment: R154). Recreates the dir from scratch every time.

    It reads the commit's own objects: replace objects are off (GIT_NO_REPLACE_OBJECTS=1 here and
    --no-replace-objects in _EXTRACT_SCRIPT, R154), and the script hashes every object it reads
    against its id (a rewritten loose object fails it). Before anything is dropped, the commit's whole
    tracked tree is hard-linked to repo_scan.unfiltered_root(dest): the platform rule pack's own
    pass scans that copy, so no drop below can hide a backdoor from it (R119). compute_code_health
    removes both."""
    _check_sha(sha)
    dest, gitdir = _extract_dir(sha), f"{_extract_dir(sha)}.gitdir"
    full = repo_scan.unfiltered_root(dest)
    q = shlex.quote
    levels = f"{q(posixpath.dirname(EXTRACT_ROOT))} {q(EXTRACT_ROOT)}"
    listing = await _run(
        provider, thread_id,
        # umask 022 under setgid-aidw dirs: the agent's scanners read the extraction (group aidw),
        # and none of them can change what another one scans.
        f"umask 022 && mkdir -p {q(EXTRACT_ROOT)} && chgrp aidw {levels} && chmod 2755 {levels} && "
        f"rm -rf {q(dest)} {q(gitdir)} {q(full)} && mkdir -p {q(dest)} && "
        f"GIT_NO_REPLACE_OBJECTS=1 GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL=/dev/null "
        f"python3 -I -c {q(_EXTRACT_SCRIPT)} {q(sha)} {q(dest)} && "
        f"cp -al {q(dest)} {q(full)}",
    )
    if not listing.ok:
        raise RuntimeError(f"code health: cannot extract commit {sha} (exit {listing.returncode}): {listing.stdout or listing.stderr}")
    paths = [line for line in (listing.stdout or "").splitlines() if line]

    # Which nested non-application dirs the commit's own .gitignore files ignore (spec §5.1). An
    # empty bare git dir gives check-ignore a repository without touching the live one -- every git
    # here runs with the pinned GIT_DIR unset (R3), or `git init` would reinitialise the live one.
    # The candidates are the commit's own paths: on stdin, never in the command (R2).
    candidates = repo_scan.nested_non_application_dirs(paths)
    ignored: frozenset[str] = frozenset()
    if candidates:
        unpinned = "env -u GIT_DIR -u GIT_WORK_TREE GIT_CONFIG_NOSYSTEM=1 GIT_CONFIG_GLOBAL=/dev/null git"
        probe = await _run(
            provider, thread_id,
            f"umask 022 && {unpinned} init -q --bare {q(gitdir)} && "
            f"{unpinned} --git-dir={q(gitdir)} --work-tree={q(dest)} check-ignore --no-index --stdin",
            stdin="".join(f"{c}\n" for c in candidates).encode("utf-8"),
        )
        if probe.returncode not in (0, 1):  # 1 = nothing ignored
            raise RuntimeError(f"code health: git check-ignore failed (exit {probe.returncode}): {probe.stdout}")
        ignored = frozenset(line.strip() for line in (probe.stdout or "").splitlines()) & frozenset(candidates)

    drop = [*repo_scan.non_application_dirs(paths, ignored), *platform_written_paths()]
    names = " -o ".join(f"-name {q(name)}" for name in _SCANNER_CONFIG_FILES)
    done = await _run(
        provider, thread_id,
        # The dropped dirs are the commit's own paths, one per line (no path holds a newline: the
        # extraction refused it), on stdin.
        f"umask 022 && cd {q(dest)} && xargs -r -d '\\n' rm -rf -- && rm -rf -- {q(gitdir)} && "
        f"find . -type f \\( {names} \\) -delete && printf '%s' {q(_PLATFORM_SEMGREPIGNORE)} > .semgrepignore",
        stdin="".join(f"{d}\n" for d in drop).encode("utf-8"),
    )
    if not done.ok:
        raise RuntimeError(f"code health: cannot prepare the extraction of {sha} (exit {done.returncode}): {done.stdout}")
    return dest


def _plain(value: Any) -> Any:
    """A set, tuple or list as a sorted list (for a stable JSON digest); anything else unchanged."""
    return sorted(value) if isinstance(value, (set, frozenset, tuple, list)) else value


def settings_snapshot(
    gitleaks_extra_stopwords: Any = (), gitleaks_extra_allow_paths: Any = (), scan_policy: Any = (),
) -> dict[str, Any]:
    """Every setting the computation reads, as used now (live), plus the org's gitleaks allowlist
    extras (they change which secrets are reported) and the repository's scan policy scopes (they
    change which findings count -- repo_scan_policy). Shown in the section (spec §4.3)."""
    snapshot = {name: _plain(getattr(config, name)) for name in _SETTINGS_READ}
    snapshot["gitleaks_extra_stopwords"] = sorted(gitleaks_extra_stopwords)
    snapshot["gitleaks_extra_allow_paths"] = sorted(gitleaks_extra_allow_paths)
    snapshot["scan_policy"] = [dict(s) for s in scan_policy]
    return snapshot


def settings_digest(snapshot: dict[str, Any]) -> str:
    """sha256 of the sorted JSON of the snapshot plus the code versions that shape the section."""
    body = {"settings": snapshot, "section_version": SECTION_VERSION, "health_score_version": repo_scan.HEALTH_SCORE_VERSION}
    return hashlib.sha256(json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest()


def toolchain_digest(lines: list[str]) -> str:
    """sha256 of the sorted toolchain lines (repo_scan.toolchain_lines plus the platform-data line)."""
    return hashlib.sha256("\n".join(sorted(lines)).encode("utf-8")).hexdigest()


# The scan image's eslint-security config and lock (codescan's lint tree). An image fact, not a tunable.
_LINT_DIR = "/opt/ratifyr/codescan/lint"


async def _platform_data_line(provider: Any, thread_id: str) -> str:
    """`platform-data <sha256>` over the image's rule packs (codescan.settings.SEMGREP_RULES_DIR, the path
    repo_scan.box_env passes the box's general semgrep pass; `find -L` follows a link), the OSV and trivy database listings the box's codescan reads (the scan-data volume's once
    it holds data, as repo_scan.box_env passes them) and the eslint config: they change with an image
    rebuild or a data refresh while `codescan tools` stays the same."""
    q = shlex.quote
    result = await _run(
        provider, thread_id,
        f"{{ find -L {q(codescan_settings.SEMGREP_RULES_DIR)} -type f -print0 | sort -z | xargs -0 sha256sum; "
        f"find {repo_scan.OSV_DB_DIR_SH} -type f -printf '%P %s %T@\\n' | sort; "
        f"find {repo_scan.TRIVY_DB_DIR} -type f -printf '%P %s %T@\\n' | sort; "
        f"sha256sum {_LINT_DIR}/eslint.config.mjs {_LINT_DIR}/package-lock.json; }} 2>/dev/null | sha256sum",
    )
    return f"platform-data {(result.stdout or '').split()[0] if result.ok and result.stdout.strip() else 'missing'}"


def _fixable(finding: Finding) -> bool:
    """Criterion 1's rule: a vulnerability is fixable only with a fixed version; anything else has a
    code-level fix."""
    return finding.category != "vulnerability" or bool((finding.package or {}).get("fixed_version"))


def _finding_dict(finding: Finding) -> dict[str, Any]:
    """One finding as a Code Health section row: rule, severity, redacted title, location, key, tool, category
    and whether it is fixable."""
    return {
        "rule_id": finding.rule_id,
        "severity": finding.severity,
        "title": redact_text(report_text.clean_text(finding.title or finding.rule_id)),
        "path": finding.file,
        "line": finding.line,
        "finding_key": finding.finding_key,
        "tool": finding.tool,
        "category": finding.category,
        "fixable": _fixable(finding),
    }


def build_section(
    report: repo_scan.ScanReport, *, sha: str, digests: dict[str, str], settings: dict[str, Any], scanned_at: str,
) -> dict[str, Any]:
    """The CodeHealthSection for one clean-extraction scan (contract §T4). Pure. Findings are the
    Code Health set in total order; gating findings are is_gating at the live severity floor with
    no baseline and no known_gaps (exit_criteria applies those), so the section is the same for
    every run that measures this commit."""
    findings = repo_scan.sort_findings(
        repo_scan.code_health_findings(report.findings, ignored_prefixes=report.ignored_prefixes, scan_policy=report.scan_policy)
    )
    floor = config.SECURITY_SEVERITY_FLOOR
    gating = [
        f for f in repo_scan.sort_findings(report.findings)
        if repo_scan.is_gating(
            f, severity_floor=floor, introduced_ids=None,
            direct_dependencies=report.direct_dependencies, ignored_prefixes=report.ignored_prefixes,
        )
    ]
    measure = repo_scan.code_health_measure(report)
    category = report_scores.code_health_category(
        measure, report.metrics, [_issue_text(f) for f in findings[:TOP_ISSUES]], len(findings), tools=list(report.tools),
    )
    public = repo_scan._public_metrics(report.metrics)  # noqa: SLF001 -- same package; strips join scratch
    return {
        "sha": sha,
        "scanned_at": scanned_at,
        "digests": dict(digests),
        "category": category,
        "findings": [_finding_dict(f) for f in findings],
        "gating_findings": [_finding_dict(f) for f in gating],
        "tools": [{"name": t["name"], "status": t["status"]} for t in report.tools],
        # The vulnerability data's date (trivy's DB); the report states it and how old it is.
        "vulnerability_data_as_of": repo_scan.vulnerability_data_as_of(report.tools),
        "degraded": sorted(t["name"] for t in report.tools if t.get("status") not in ("ok", "not_applicable")),
        # The repository's declared scan policy and what it did here: every scope with the count it
        # took out of `findings` (repo_scan_policy). The report and the Quality tab show these rows.
        "scoped": repo_scan.scan_policy_rows(report.findings, ignored_prefixes=report.ignored_prefixes, scan_policy=report.scan_policy),
        "metrics": {k: v for k, v in public.items() if k in ("size", "complexity", "duplication", "documentation")},
        "settings": settings,
        # The raw numbers behind the score (spec §4.3): float subscores, the security-tool coverage
        # fraction and multiplier, and the weights health_score used.
        "raw": {k: measure.get(k) for k in ("raw", "subscores", "coverage_fraction", "coverage_multiplier", "weights_used")},
    }


def _kept_measure(
    kept: list[dict[str, Any]], tools: list[dict[str, Any]], metrics: dict[str, Any], raw: Mapping[str, Any],
) -> dict[str, Any]:
    """repo_scan.health_score over the kept findings with the section's own tools, metrics and coverage
    fraction: the measure build_section would have computed for the scan without the dropped ones."""
    security_tools = frozenset(repo_scan.PROFILES["code_health"]) & repo_scan._SECURITY_TOOL_NAMES  # noqa: SLF001
    security_by_severity, maintainability_count = repo_scan._graded_tallies(SimpleNamespace(**f) for f in kept)  # noqa: SLF001
    return repo_scan.health_score(
        security_by_severity=security_by_severity,
        security_measured=any(t.get("name") in security_tools and t.get("status") != "not_applicable" for t in tools),
        maintainability_count=maintainability_count,
        metrics=metrics,
        kloc=repo_scan.kloc_from_metrics(metrics),
        coverage_fraction=raw.get("coverage_fraction", 1.0),
    )


def report_only_bypass(section: Mapping[str, Any], keys: Iterable[str]) -> dict[str, Any]:
    """`section` with its no_auth_bypass findings whose finding_key is in `keys` (the run's inherited
    ones, repo_scan.inherited_bypass_keys) at report-only weight (A49, U2): out of `findings` and the
    score, as the old report-only jwt-* rules were, with `category` and `raw` recomputed as
    build_section would have for the scan without them -- the top-issue texts rebuilt by _issue_text
    from the kept dicts, which hold every field it reads. `gating_findings`, `degraded`, `tools` and
    `metrics` are unchanged: criterion 1 grades bypass findings by count, criterion 2 by `degraded`.
    Nothing to drop -> `section` itself. Pure."""
    keys = frozenset(keys)
    findings = list(section.get("findings") or [])
    dropped = {i for i, f in enumerate(findings) if repo_scan.is_bypass_rule(f.get("rule_id")) and f.get("finding_key") in keys}
    if not dropped:
        return section  # type: ignore[return-value] -- the caller's own dict, unchanged
    kept = [f for i, f in enumerate(findings) if i not in dropped]
    items = [
        _issue_text(SimpleNamespace(file=f.get("path"), line=f.get("line"), title=f.get("title"),  # type: ignore[arg-type]
                                    rule_id=f.get("rule_id"), severity=f.get("severity")))
        for f in kept[:TOP_ISSUES]
    ]
    tools = list(section.get("tools") or [])
    metrics = dict(section.get("metrics") or {})
    raw = section.get("raw") or {}
    measure = _kept_measure(kept, tools, metrics, raw)
    return {
        **section,
        "findings": kept,
        "category": report_scores.code_health_category(measure, metrics, items, len(kept), tools=tools),
        "raw": {k: measure.get(k) for k in ("raw", "subscores", "coverage_fraction", "coverage_multiplier", "weights_used")},
    }


async def compute_code_health(provider: Any, thread_id: str, *, owner: str, repo: str, sha: str) -> dict[str, Any]:
    """The Code Health section for `sha` (full 40/64-hex), cache-first. On a miss: extract, copy into
    a scan box, clean up, scan with the `code_health` profile in root mode, build, then cache (unless
    degraded, or the copy wasn't exclusive -- P23) and return the row the cache holds (first writer
    wins). Cache errors fail open (it scans anyway). Raises ValueError / RuntimeError as extract_commit,
    and RuntimeError when no scan box starts."""
    from .sandbox import scan_box  # local: keeps this module importable without the sandbox package

    _check_sha(sha)
    stopwords, allow_paths = await repo_scan.org_gitleaks_allowlist()
    scopes = await repo_scan_policy.scopes_for_repo(owner, repo)
    settings = settings_snapshot(stopwords, allow_paths, scopes)
    # A probe box (no tree): the toolchain the scan box will run, before anything is extracted.
    async with scan_box.open_box(provider, thread_id, source=None, lifetime_seconds=int(config.REPO_SCAN_TOOL_TIMEOUT_SECONDS)) as probe:
        lines = [*await repo_scan.toolchain_lines(probe, thread_id), await _platform_data_line(probe, thread_id)]
    digests = {"toolchain": toolchain_digest(lines), "settings": settings_digest(settings)}
    # What the digest covers, so two scans of one SHA that land on different digests (and so different
    # cache rows and Toolchain lines) can be told apart from the logs.
    logger.info("code health %s/%s@%s toolchain %s: %s", owner, repo, sha[:12], digests["toolchain"][:12], " | ".join(sorted(lines)))
    try:
        cached = await code_health_cache.get_section(owner, repo, sha, digests["toolchain"], digests["settings"])
    except Exception:  # noqa: BLE001 -- the cache is an optimization; a DB blip must not stop the measurement
        logger.warning("code health: cache read failed for %s/%s@%s; scanning", owner, repo, sha, exc_info=True)
        cached = None
    if cached is not None:
        return cached

    root = _extract_dir(sha)
    # Auth Phase 3a, R6: a blocking agent sweep before every Code Health extraction -- no agent
    # process left by a turn, a test run or an app is still running while the platform writes its
    # scratch and copies it out. Raises when the kill fails (the measurement then reads "not measured"
    # at every caller). Ruling P23: the sweep's claim is held until the scan box holds its copy, so no
    # other agent exec runs in between, and only such a scan is shared. The scan itself runs after:
    # nothing in the sandbox reaches the box.
    async with contextlib.AsyncExitStack() as stack:
        async with agent_sweep.exclusive(provider, thread_id) as alone:
            try:
                await extract_commit(provider, thread_id, sha)
                box = await stack.enter_async_context(scan_box.open_box(
                    provider, thread_id, source=root,
                    # ponytail: as in repo_scan.run_repo_scan, every tool end to end.
                    lifetime_seconds=int(config.REPO_SCAN_TOOL_TIMEOUT_SECONDS) * (len(repo_scan.PROFILES["code_health"]) + 2),
                ))
            finally:
                try:
                    await provider.exec_in_sandbox(
                        thread_id,
                        f"rm -rf -- {shlex.quote(root)} {shlex.quote(root + '.gitdir')} {shlex.quote(repo_scan.unfiltered_root(root))}",
                        runs_as="platform",
                    )
                except Exception:  # noqa: BLE001 -- cleanup must never mask the scan's own outcome
                    logger.warning("code health: could not remove %s", root, exc_info=True)
        report = await repo_scan.run_repo_scan(
            provider, thread_id, profile="code_health", root=root, box=box,
            gitleaks_extra_stopwords=stopwords, gitleaks_extra_allow_paths=allow_paths,
            scan_policy=scopes,
        )

    # Through JSON once, so a miss returns exactly what a later hit reads back (lists, not tuples).
    section = json.loads(json.dumps(build_section(
        report, sha=sha, digests=digests, settings=settings,
        scanned_at=datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    )))
    if section["degraded"]:
        logger.warning("code health: %s/%s@%s degraded (%s); not cached", owner, repo, sha, ", ".join(section["degraded"]))
        return section
    if not alone:
        # The row is shared: the light job would serve it as its own (P23).
        logger.warning("code health: %s/%s@%s scanned while other agent work could still run; not cached", owner, repo, sha)
        return section
    try:
        await code_health_cache.put_section(owner, repo, sha, digests["toolchain"], digests["settings"], section)
        # put_section never overwrites (first writer wins): return what the cache now holds, so a
        # concurrent scan of the same key (a run and a light job) and this one hand back ONE section.
        stored = await code_health_cache.get_section(owner, repo, sha, digests["toolchain"], digests["settings"])
    except Exception:  # noqa: BLE001 -- same: never lose a finished measurement over the cache
        logger.warning("code health: cache write failed for %s/%s@%s", owner, repo, sha, exc_info=True)
        stored = None
    return stored if stored is not None else section


# --- badges ------------------------------------------------------------------------------------

# The codescan badges a generated repository's README shows, in display order: (name, label). The names are
# the files codescan's own `--badges` writes; the labels are its labels.
BADGES: tuple[tuple[str, str], ...] = (
    ("codescan", "codescan"), ("health", "code health"), ("security", "security"),
    ("complexity", "complexity"), ("duplication", "duplication"), ("maintainability", "maintainability"),
)
# The appscan badges the same workflow writes beside them (appscan's `--badges` names and labels). The platform
# seeds none of these at exit: the README shows them once CI has run on main, like the codescan ones.
APP_BADGES: tuple[tuple[str, str], ...] = (
    ("appscan", "appscan"), ("app-scan", "app scan"), ("dast", "dast"),
    ("accessibility", "accessibility"), ("performance", "performance"), ("routes", "route security"),
)
# The branch the badge images live on (codescan's README names the same one for its Action): never the work
# branch, so publishing them never moves the branch under review.
BADGES_BRANCH = "badges"
# The folder on the badges branch that the repository's own CI writes on every push to main (the stacks sample's
# workflow): what the README shows (owner decision 2026-12-24, owner-actions 9.12 A).
CI_BADGE_FOLDER = "badges"


def badge_folder(branch: str) -> str:
    """Where a run's own badges sit on the badges branch (exit seeding): one folder per work branch, so a branch
    that is never merged changes nothing another branch shows. The README names CI_BADGE_FOLDER instead."""
    return f"badges/{branch}"


def badge_files(section: Mapping[str, Any], folder: str) -> dict[str, str]:
    """The measured section's codescan badges (passed / N gating / incomplete, the score and one per row,
    each self-reported) as `<folder>/<name>.json` and `.svg` -> text, written by ratifyr-report's own
    writer, so they match codescan's. A row that is not measured is a grey 'unmeasured'."""
    category = section.get("category") or {}
    rows = {r.get("key"): r.get("score") for r in category.get("rows") or []}
    badges = {
        "codescan": status_badge("codescan", len(section.get("gating_findings") or []), section.get("degraded") or []),
        "health": score_badge("code health", category.get("score")),
        **{name: score_badge(label, rows.get(name)) for name, label in BADGES[2:]},
    }
    with tempfile.TemporaryDirectory() as tmp:
        write_badges(tmp, badges)
        return {f"{folder}/{p.name}": p.read_text(encoding="utf-8") for p in sorted(Path(tmp).iterdir())}


def badge_line(owner: str, repo: str, *, app: bool = True) -> str:
    """The README's badge images: the ones the repository's CI writes on main (CI_BADGE_FOLDER), so the README
    shows the default branch's current numbers after a merge; a first pull request shows none until CI has run
    on main. Absolute github.com/<owner>/<repo>/raw/ URLs, which GitHub renders in a private repository too
    (shields.io cannot read one, and a root-relative path does not render). codescan's six, then appscan's when
    the CI scans the running app (`app`, start_file.launches_app): a code-only workflow writes no app badge."""
    base = f"https://github.com/{owner}/{repo}/raw/{BADGES_BRANCH}/{CI_BADGE_FOLDER}"
    return " ".join(f"![{label}]({base}/{name}.svg)" for name, label in (*BADGES, *(APP_BADGES if app else ())))


def _demo_badges() -> None:
    """badge_files: the six badges as JSON and SVG under the folder, gating, degraded and unmeasured rows;
    badge_line's URLs."""
    section = {
        "category": {"score": 87.4, "rows": [{"key": "security", "score": 90.0}, {"key": "complexity", "score": None}]},
        "gating_findings": [{}, {}], "degraded": [],
    }
    files = badge_files(section, "badges/ai-dev-workflow/s1")
    assert sorted(files) == sorted(f"badges/ai-dev-workflow/s1/{n}.{x}" for n, _ in BADGES for x in ("json", "svg")), sorted(files)
    msg = {p.rsplit("/", 1)[1]: json.loads(t)["message"] for p, t in files.items() if p.endswith(".json")}
    assert msg["codescan.json"].startswith("2 gating") and msg["health.json"].startswith("87/100"), msg
    assert msg["security.json"].startswith("90/100") and msg["complexity.json"].startswith("unmeasured"), msg
    assert msg["duplication.json"].startswith("unmeasured"), msg
    assert all(t.startswith("<svg") for p, t in files.items() if p.endswith(".svg"))
    degraded = badge_files({**section, "degraded": ["semgrep"]}, "f")
    assert json.loads(degraded["f/codescan.json"])["message"].startswith("incomplete (semgrep)"), degraded["f/codescan.json"]
    line = badge_line("o", "r")
    assert line.count("![") == len(BADGES) + len(APP_BADGES) == 12, line
    assert line.startswith("![codescan](https://github.com/o/r/raw/badges/badges/codescan.svg)"), line
    assert line.endswith("![route security](https://github.com/o/r/raw/badges/badges/routes.svg)"), line
    code_only = badge_line("o", "r", app=False)
    assert code_only.count("![") == len(BADGES) and line.startswith(code_only + " "), "code-only CI: codescan's six"
    print("code_health badges self-check: all assertions passed")


def _demo() -> None:  # pragma: no cover -- `cd agent && uv run python -m src.code_health`
    """Self-check of Code Health: sha validation, section building and cutoffs, extraction from git objects
    only, the cache keyed by toolchain and settings digests, and its failure modes."""
    _Box: Any
    adj: Any
    alone: Any
    asyncio: Any
    box: Any
    contextlib: Any
    exc: Any
    exit_criteria: Any
    f: Any
    fake_exclusive: Any
    fake_open_box: Any
    fake_scan: Any
    full: Any
    get_section: Any
    j: Any
    k3: Any
    k5: Any
    listing: Any
    name: Any
    no_allowlist: Any
    nx: Any
    nx_build: Any
    nx_lint: Any
    ok: Any
    patch: Any
    put_section: Any
    replace: Any
    report: Any
    run_compute: Any
    scans: Any
    secret_title: Any
    sha: Any
    store: Any
    subprocess: Any
    sys: Any
    tempfile: Any
    types: Any
    want: Any
    warned: Any
    withk: Any
    def _s01_sha_validation_a_full_40_64() -> None:
        """Cases: only a full commit sha is accepted, and the section's findings, top issues and scope rows are
        built from a scan report."""
        nonlocal adj, asyncio, contextlib, exit_criteria, f, j, k3, k5, nx, nx_build, nx_lint, ok, patch, replace, report, secret_title, sha, types, withk
        import asyncio
        import contextlib
        import types
        from dataclasses import replace
        from unittest.mock import patch

        sha = "a" * 40
        ok = types.SimpleNamespace(ok=True, returncode=0, stdout="", stderr="")

        # --- SHA validation: a full 40/64-hex SHA only (the cache key must be the full commit) ------
        for bad in ("HEAD", "a" * 39, "A" * 40, "a" * 40 + "; rm -rf /", None):
            try:
                _check_sha(bad)  # type: ignore[arg-type]
                raise AssertionError(f"accepted {bad!r}")
            except ValueError:
                pass
        _check_sha("b" * 64)

        # --- digests: stable, order-independent, and live (a pinned override changes them) ----------
        snap = settings_snapshot(("b", "a"), ())
        assert snap["gitleaks_extra_stopwords"] == ["a", "b"] and "HEALTH_WEIGHT_SECURITY" in snap
        assert isinstance(snap["AIDW_DEV_DEPENDENCY_GROUPS"], list), "frozenset settings serialize sorted"
        assert settings_digest(snap) == settings_digest(dict(reversed(list(snap.items()))))
        with patch.object(config, "LIZARD_MAX_CCN", 999):
            assert settings_digest(settings_snapshot(("b", "a"), ())) != settings_digest(snap), "read live, never snapshotted"
        _scope = {"tool": "bandit", "rule_id": "B603", "paths": ["agent"], "reason": "the agent execs tools"}
        assert settings_snapshot((), (), (_scope,))["scan_policy"] == [_scope] and snap["scan_policy"] == []
        assert settings_digest(settings_snapshot((), (), (_scope,))) != settings_digest(snap), "a scan policy is a different measurement"
        assert settings_digest(settings_snapshot(("b", "a"), ("**/e2e/**",))) != settings_digest(snap), "org allowlist is an input"
        assert toolchain_digest(["semgrep 1.175.0", "trivy Version: 0.74.0"]) == toolchain_digest(["trivy Version: 0.74.0", "semgrep 1.175.0"])

        # --- build_section: the Code Health set, the gate's set, fixability, capped issue texts ------
        def f(key: str, **kw: Any) -> Finding:
            """A finding with key `key` and the given overrides."""
            base = dict(finding_key=key, tool="semgrep", rule_id=f"r.{key}", severity="medium", raw_severity="m",
                        file=f"src/{key}.ts", line=3, message="m", category="sast", title=f"Title {key}", sources=("semgrep",))
            return Finding(**{**base, **kw})

        vendored = f("v1", file="src/vendor/v.js", severity="high")                     # application code (root rule)
        accepted = f("cve", tool="osv-scanner", category="vulnerability", rule_id="CVE-1", file="package-lock.json",
                     package={"name": "braces", "version": "3.0.3", "dev_only": True}, sources=("osv-scanner",))
        fixed = replace(accepted, finding_key="cve2", rule_id="CVE-2", package={"name": "x", "fixed_version": "2.0.0"})
        nofix = replace(accepted, finding_key="cve3", rule_id="CVE-3", package={"name": "y"})   # runtime, no fix
        licence = f("lic", category="license", rule_id="GPL-3.0", file="package.json", severity="high", tool="trivy", sources=("trivy",))
        scratch = f("scr", file="agent-work/x.json", severity="critical")
        secret_title = f("sec", category="secret", tool="gitleaks", title="Secret: ghp_" + "Zx9Qw3Er5Ty7Ui9Op1As3Df5Gh7Jk9Lz1Xc3V",
                         severity="critical", sources=("gitleaks",))
        quality = f("q", category="maintainability", rule_id="aidw.nosem", severity="low", tool="nosem", sources=("nosem",))
        report = repo_scan.ScanReport(
            findings=(vendored, accepted, fixed, nofix, licence, scratch, secret_title, quality),
            metrics={"complexity": {"mean_ccn": 2.0, "max_ccn": 4, "_by_path": {}}, "duplication": {"percent": 1.5, "clones": []},
                     "outdated": {"total": 9}},
            tools=({"name": "semgrep", "status": "ok", "version": "1"}, {"name": "trivy", "status": "failed"},
                   {"name": "bandit", "status": "not_applicable"}),
            repo={}, deduped_count=0, ignored_prefixes=frozenset(),
        )
        section = build_section(report, sha=sha, digests={"toolchain": "t", "settings": "s"}, settings=snap, scanned_at="2026-10-09T00:00:00Z")
        assert set(section) == {"sha", "scanned_at", "digests", "category", "findings", "gating_findings", "tools",
                                "degraded", "scoped", "metrics", "settings", "raw", "vulnerability_data_as_of"}, sorted(section)
        assert section["scoped"] == [], "no scan policy: nothing scoped, and the row list says so"
        assert section["vulnerability_data_as_of"] is None, "the failed trivy run recorded no database date"
        assert set(section["raw"]) == {"raw", "subscores", "coverage_fraction", "coverage_multiplier", "weights_used"}, section["raw"]
        keys = [d["finding_key"] for d in section["findings"]]
        assert set(keys) == {"v1", "cve2", "cve3", "sec", "q"}, keys          # no risk-accepted, licence or scratch
        assert keys[0] == "sec", "total order: worst severity first"
        assert [d["finding_key"] for d in section["gating_findings"]] == ["sec", "lic", "v1", "cve2", "cve3"], section["gating_findings"]
        assert {d["finding_key"]: d["fixable"] for d in section["gating_findings"]} == {
            "sec": True, "v1": True, "cve2": True, "cve3": False, "lic": True}
        assert set(section["findings"][0]) == {"rule_id", "severity", "title", "path", "line", "finding_key", "tool", "category", "fixable"}
        assert "ghp_" not in json.dumps(section), "finding text is redacted"
        assert section["tools"] == [{"name": "semgrep", "status": "ok"}, {"name": "trivy", "status": "failed"},
                                    {"name": "bandit", "status": "not_applicable"}]
        assert section["degraded"] == ["trivy"]
        assert section["metrics"] == {"complexity": {"mean_ccn": 2.0, "max_ccn": 4}, "duplication": {"percent": 1.5, "clones": []}}
        issues = section["category"]["issues"]
        assert len(issues["items"]) == TOP_ISSUES and issues["more"] == 5 - TOP_ISSUES, issues
        assert all(len(text) <= ISSUE_CHARS for text in issues["items"])
        assert issues["items"][0].startswith("[critical] ") and issues["items"][0].endswith("@ src/sec.ts:3"), issues["items"][0]
        long_path = replace(vendored, finding_key="lp", file="apps/" + "deep/" * 40 + "file.ts", line=12)
        text = _issue_text(long_path)
        assert len(text) <= ISSUE_CHARS and text.endswith("file.ts:12"), text
        # Neutralized before the clip (report_text's order): the U+2060s it inserts never push past the cap.
        text = _issue_text(replace(vendored, finding_key="mn", title="@a #1 " * 30))
        assert len(text) <= ISSUE_CHARS and "\u2060" in text, text

        def _s01_golden_fixture_and_bypass() -> None:
            """The golden nextjs fixture end to end through the Code Health set, measure and category, and report_only_bypass at report-only weight."""
            nonlocal adj, exit_criteria, j, k3, k5, nx, nx_build, nx_lint, withk
            # --- golden fixture, nextjs run 922d30c1 (spec §11): its real finding set, the accepted dev-only
            # braces CVE included, end to end through the Code Health set, measure and category. The CVE is
            # risk-accepted (dev-only, no fix), so it is neither listed nor scored: 99, the same as without it.
            # Counted, it would drag Code Health to 79, under the floor (audit A3/C3/E4: 82 -> 66).
            nx_lint = f("nx1", tool="eslint-security", rule_id="sonarjs/no-nested-conditional", severity="low",
                        file="apps/web/src/components/Header.tsx", line=7, sources=("eslint-security",))
            nx_braces = f("nx2", tool="osv-scanner", category="vulnerability", rule_id="CVE-2026-93687", severity="high",
                          file="apps/web/package-lock.json", line=None, sources=("osv-scanner",),
                          package={"name": "braces", "version": "3.0.3", "dev_only": True})
            nx = repo_scan.ScanReport(
                findings=(nx_lint, nx_braces),
                metrics={"size": {"languages": [{"name": "TypeScript", "code": 2170}]},
                         "complexity": {"mean_ccn": 1.24, "max_ccn": 10}, "duplication": {"percent": 0.0}},
                tools=tuple({"name": n, "status": "ok"} for n in ("semgrep", "trivy", "gitleaks", "osv-scanner", "checkov",
                                                                  "eslint-security", "lizard", "jscpd", "scc", "syft"))
                + ({"name": "bandit", "status": "not_applicable"}, {"name": "interrogate", "status": "not_applicable"}),
                repo={}, deduped_count=0, ignored_prefixes=frozenset(),
            )

            def nx_build(r: repo_scan.ScanReport) -> dict:
                """build_section over `r` with fixed digests, settings and scan time."""
                return build_section(r, sha=sha, digests={"toolchain": "t", "settings": "s"}, settings=snap, scanned_at="2026-10-09T00:00:00Z")

            nx_section = nx_build(nx)
            assert nx_section["category"]["score"] >= 80, nx_section["category"]
            assert nx_section["category"]["score"] == nx_build(replace(nx, findings=(nx_lint,)))["category"]["score"]
            assert [d["finding_key"] for d in nx_section["findings"]] == ["nx1"], nx_section["findings"]
            assert nx_section["raw"]["subscores"]["security"] == 98.0 and nx_section["raw"]["coverage_multiplier"] == 1.0, nx_section["raw"]

            # --- report_only_bypass (A49): an inherited no_auth_bypass finding counts at report-only weight,
            # as the old report-only jwt-* rules did -- out of the score, the rows and the finding list, never
            # out of gating_findings (criterion 1 grades it by count); a new one keeps full weight ---------
            from . import exit_criteria

            bypass_id = "opt.aidw.semgrep-rules.aidw-platform.auth-bypass-token-validation-off-dotnet"
            k3 = f("K", rule_id=bypass_id, severity="high", file="apps/api/Program.cs", line=3)
            k5 = replace(k3, line=5)
            j = replace(k3, finding_key="J", file="apps/api/Other.cs")
            withk = nx_build(replace(nx, findings=(nx_lint, k3, k5)))
            assert withk["category"]["score"] == 64, withk["category"]
            assert {r["key"]: r["score"] for r in withk["category"]["rows"]}["security"] == 52, withk["category"]["rows"]
            raw_c10 = exit_criteria.code_health_floor_criterion(withk)
            assert raw_c10.status == exit_criteria.NOT_MET, raw_c10
            assert [i.ref["finding_key"] for i in raw_c10.items] == ["K", "K", "nx1"], raw_c10.items
            adj = report_only_bypass(withk, {"K"})
            assert adj["category"] == nx_section["category"] and adj["category"]["score"] == 99, adj["category"]
            assert adj["findings"] == nx_section["findings"] and adj["raw"] == nx_section["raw"]
            assert adj["gating_findings"] == withk["gating_findings"] and len(adj["gating_findings"]) == 2, "both K stay for criterion 1"
            assert (adj["degraded"], adj["tools"], adj["metrics"]) == (withk["degraded"], withk["tools"], withk["metrics"])
            assert exit_criteria.code_health_floor_criterion(adj).status == exit_criteria.MET
        return _s01_golden_fixture_and_bypass()
    _s01_sha_validation_a_full_40_64()
    def _s02_the_top_issues_move_up_past() -> None:
        """Cases: the Code Health floor criterion, and the extraction script refusing anything but regular files
        of the commit."""
        nonlocal _Box, box, exc, full, listing, name, subprocess, sys, tempfile, want
        with patch.object(config, "AIDW_CODE_HEALTH_FLOOR", 100):
            c10 = exit_criteria.code_health_floor_criterion(adj)
            assert c10.status == exit_criteria.NOT_MET and [i.ref for i in c10.items] == [{"finding_key": "nx1"}], c10.items
        new_j = report_only_bypass(nx_build(replace(nx, findings=(nx_lint, k3, k5, j))), {"K"})
        only_j = nx_build(replace(nx, findings=(nx_lint, j)))
        assert new_j["category"] == only_j["category"], (new_j["category"], only_j["category"])  # issues included
        assert new_j["category"]["score"] == 79 and new_j["findings"] == only_j["findings"], new_j["category"]
        assert report_only_bypass(withk, set()) is withk and report_only_bypass(withk, {"J"}) is withk
        # The top issues move up past the dropped findings (rebuilt from the kept dicts), never go empty:
        # three inherited high K findings fill the top 3, two kept ones must take their place; and with
        # more kept findings than TOP_ISSUES the list is capped and `more` counts the rest.
        kept4 = tuple(f(f"m{i}", severity="medium", file=f"apps/web/m{i}.ts", line=i) for i in range(4))
        for kept in (kept4[:2], kept4):
            dropped3 = nx_build(replace(nx, findings=(*kept, k3, k5, replace(k3, line=7))))
            assert dropped3["category"]["issues"]["items"][0].endswith("@ apps/api/Program.cs:3"), "the K findings sort first"
            want = nx_build(replace(nx, findings=kept))["category"]["issues"]
            got = report_only_bypass(dropped3, {"K"})["category"]["issues"]
            assert got == want and len(got["items"]) == min(len(kept), TOP_ISSUES), (got, want)
            assert got["more"] == max(len(kept) - TOP_ISSUES, 0), got
        # A rebuilt text equals build_section's own, redaction and neutralizing included (the stored title
        # is already redacted and cleaned; doing it again changes nothing).
        noisy = replace(secret_title, title=secret_title.title + " @a #1")
        assert report_only_bypass(nx_build(replace(nx, findings=(noisy, k3, k5, replace(k3, line=7)))), {"K"})["category"] == \
            nx_build(replace(nx, findings=(noisy,)))["category"]

        def _s02_extract_commit() -> None:
            """extract_commit: the application tree, cleaned of repo scanner config -- isolated mode, the unfiltered copy, the scratch directory, check-ignore, scanner ignore files and platform-written files."""
            nonlocal _Box, box, exc, full, listing, name, subprocess, sys, tempfile
            # --- extract_commit: the application tree, cleaned of repo scanner config ------------------
            # Auth Phase 3a: every exec is the platform's, and each passes sandbox_command -- so the platform
            # refusals (a bare python3, /tmp, npx...) are applied to the real command strings here.
            from .sandbox.provider import sandbox_command

            class _Box:
                """Stand-in sandbox that records platform commands and answers the extraction listing, ignore checks
            and scan reads."""
                def __init__(self, listing: str, ignored: str = "", fail_extract: bool = False) -> None:
                    """Holds the tree listing, the ignored paths and whether extraction fails."""
                    self.commands: list[str] = []
                    self.stdins: list[str | None] = []
                    self.listing, self.ignored, self.fail_extract = listing, ignored, fail_extract

                async def exec_in_sandbox(self, thread_id: str, command: str, *, runs_as: str, stdin: bytes | None = None,
                                          **_kw: Any) -> Any:
                    """Records the platform command and its stdin, then answers it from the canned listing and
                files."""
                    assert runs_as == "platform", (runs_as, command)
                    sandbox_command(command, runs_as=runs_as)
                    self.commands.append(command)
                    self.stdins.append(None if stdin is None else stdin.decode("utf-8"))
                    if command.startswith(f"{repo_scan.CODESCAN_CLI} tools && "):  # repo_scan.toolchain_lines
                        out = "trivy 9.9.9\nbandit  9.9.9\n--- codescan version ---\n{\n  \"image\": \"codescan\"\n}\n"
                        return types.SimpleNamespace(ok=True, returncode=0, stdout=out, stderr="")
                    if command.endswith("| sha256sum") or "| sha256sum'" in command:  # _platform_data_line
                        return types.SimpleNamespace(ok=True, returncode=0, stdout="f00d  -\n", stderr="")
                    if "python3 " in command:
                        if self.fail_extract:
                            return types.SimpleNamespace(ok=False, returncode=1, stdout="fatal: Not a valid object name", stderr="")
                        return types.SimpleNamespace(ok=True, returncode=0, stdout=self.listing, stderr="")
                    if "check-ignore" in command:
                        return types.SimpleNamespace(ok=bool(self.ignored), returncode=0 if self.ignored else 1, stdout=self.ignored, stderr="")
                    return ok

            listing = "\n".join([".ai-dev-workflow/s.json", "apps/web/vendor/w.js", "apps/api/bin/z.txt", "src/vendor/v.js", "src/app.js", ".gitignore"])
            box = _Box(listing, ignored="apps/web/vendor\nwarning: noise\n")
            assert asyncio.run(extract_commit(box, "t", sha)) == f"{EXTRACT_ROOT}/{sha}"
            assert len(box.commands) == 3 and all(c.startswith("env -u ") for c in box.commands), box.commands
            assert "git archive" not in " ".join(box.commands)
            # Fix round 2: isolated mode -- the script runs with cwd = the agent's repo, and a plain
            # `python3 -c` would import a hashlib.py (or subprocess.py) planted there before the stdlib.
            assert "GIT_CONFIG_GLOBAL=/dev/null python3 -I -c " in box.commands[0], box.commands[0]
            # Task 0c (R119): the commit's unfiltered tree is hard-linked aside BEFORE anything is dropped --
            # the platform rule pack's own pass scans that copy (repo_scan.unfiltered_root), so no drop below
            # (non-application dirs, .gitignored dirs, scanner config) can hide a backdoor from it.
            full = repo_scan.unfiltered_root(f"{EXTRACT_ROOT}/{sha}")
            assert f"rm -rf {EXTRACT_ROOT}/{sha} {EXTRACT_ROOT}/{sha}.gitdir {full} && " in box.commands[0], box.commands[0]
            assert box.commands[0].index("python3 -I -c") < box.commands[0].index(f"&& cp -al {EXTRACT_ROOT}/{sha} {full}"), box.commands[0]
            # R3: under the platform's /workspace/scratch, made 2755 setgid aidw, with a 022 umask -- the
            # agent's scanners read it and can't write it; never /tmp.
            assert EXTRACT_ROOT.startswith("/workspace/scratch/") and "/tmp" not in " ".join(box.commands)
            assert box.commands[0].startswith("env -u ANTHROPIC_API_KEY -u COPILOT_GITHUB_TOKEN "), box.commands[0]
            assert (f"umask 022 && mkdir -p {EXTRACT_ROOT} && chgrp aidw /workspace/scratch {EXTRACT_ROOT} && "
                    f"chmod 2755 /workspace/scratch {EXTRACT_ROOT} && ") in box.commands[0], box.commands[0]
            # The bare repo for check-ignore is another repository than the pinned one: GIT_DIR unset, or
            # `git init` would reinitialise the live repo.git. The commit's paths ride stdin, never argv
            # (a dir named `python3/` or `npx/` in the commit would otherwise trip a platform refusal).
            assert box.commands[1].count("env -u GIT_DIR -u GIT_WORK_TREE ") == 2, box.commands[1]
            assert box.stdins[1] == "apps/api/bin\napps/web/vendor\nsrc/vendor\n" and "vendor" not in box.commands[1], "every nested candidate is asked"
            cleanup, dropped = box.commands[2], (box.stdins[2] or "").splitlines()
            assert dropped == [".ai-dev-workflow", "apps/web/vendor", "traceability-matrix.md"], dropped  # bin/ not ignored -> kept; src/vendor kept
            argv = shlex.split(cleanup)
            assert "xargs -r -d '\\n' rm -rf -- && " in argv[argv.index("-c") + 1] and "vendor" not in cleanup, cleanup
            for name in _SCANNER_CONFIG_FILES:
                assert f"-name {name}" in cleanup, name
            # Secret-scanner ignore files no flag overrides: deleted, so a committed one never hides a leak.
            for name in (".gitleaksignore", "trivy-secret.yaml"):
                assert f"-name {name}" in cleanup, name
            assert "> .semgrepignore" in cleanup

            # Files the platform itself writes into the repo are never application code (a gitleaks
            # generic-api-key on a traceability-matrix.md table row gated criterion 1 and dragged Code
            # Health 100 -> 59): the extraction both scopes scan drops them, so no scanner sees a secret-
            # looking line planted there -- while the same line in an application file (or an app's own
            # file of the same name below the root) is still extracted and scanned.
            # Only the derived traceability matrix is dropped. CHANGELOG.md and APPROVALS.md hold original
            # text the coding agent can also write -- a secret pasted there must still be found.
            box = _Box("\n".join(["traceability-matrix.md", "CHANGELOG.md", "APPROVALS.md", "docs/CHANGELOG.md", "src/app.js"]))
            asyncio.run(extract_commit(box, "t", sha))
            removed = set((box.stdins[-1] or "").splitlines())
            assert "traceability-matrix.md" in removed, removed
            assert not removed & {"src/app.js", "docs/CHANGELOG.md", "CHANGELOG.md", "APPROVALS.md"}, removed
            try:
                asyncio.run(extract_commit(_Box("", fail_extract=True), "t", sha))
                raise AssertionError("an unreadable commit must raise")
            except RuntimeError as exc:
                assert "Not a valid object name" in str(exc)
            # Task 0c (R154): the extraction script reads the commit's own blobs. It ignores a `git replace`
            # the agent made, and it fails (extract_commit raises, so Code Health isn't measured) on a path it
            # can't write or list faithfully. Real git, plumbing only: a tree can hold a name some file
            # systems refuse. GIT_NO_REPLACE_OBJECTS stays out of the env here, so the script's own
            # --no-replace-objects must do it; extract_commit sets the env var as well.
            import subprocess
            import sys
            import tempfile

            assert "GIT_NO_REPLACE_OBJECTS=1 GIT_CONFIG_NOSYSTEM=1 " in box.commands[0], box.commands[0]
        return _s02_extract_commit()
    _s02_the_top_issues_move_up_past()
    def _s03_regular_files_only_as_on_dev() -> None:
        """Cases: the extraction script run on a real temporary git repo extracts regular files only and refuses
        symlinks, odd names and tampered objects."""
        nonlocal alone, fake_exclusive, fake_open_box, fake_scan, get_section, name, no_allowlist, put_section, run_compute, scans, store
        with tempfile.TemporaryDirectory() as tmp:
            def git(*args: str, data: bytes = b"") -> str:
                """Runs git in the temporary repo and returns its stripped stdout."""
                return subprocess.run(["git", "-c", "user.name=demo", "-c", "user.email=demo@example.test", *args],
                                      cwd=tmp, input=data, check=True, capture_output=True).stdout.decode().strip()

            git("init", "-q")
            seam_blob = git("hash-object", "-w", "--stdin", data=b"AIDW_TEST_AUTH\n")
            git("replace", seam_blob, git("hash-object", "-w", "--stdin", data=b"clean\n"))
            assert git("cat-file", "-p", seam_blob) == "clean", "the control: plain git reads the replacement"

            def tree_of(*entries: tuple[str, str, bytes]) -> str:  # (mode type, oid, name)
                """Builds a git tree object from (mode type, oid, name) entries; returns its oid."""
                return git("mktree", "-z", data=b"".join(b"%s %s\t%s\0" % (m.encode(), o.encode(), n) for m, o, n in entries))

            def run(commit: str, *, isolated: bool = True) -> subprocess.CompletedProcess[str]:  # -I, as extract_commit runs it
                """Runs the extraction script on `commit` (isolated Python by default)."""
                return subprocess.run([sys.executable, *(["-I"] if isolated else []), "-c", _EXTRACT_SCRIPT, commit, f"{tmp}/out"],
                                      cwd=tmp, capture_output=True, text=True)

            def extract(name: bytes) -> subprocess.CompletedProcess[str]:
                """Extracts a one-file commit whose file is named `name`."""
                return run(git("commit-tree", tree_of(("100644 blob", seam_blob, name)), "-m", "x"))

            done = extract(b"Seam.cs")
            assert (done.returncode, done.stdout.split()) == (0, ["Seam.cs"]), done
            with open(f"{tmp}/out/Seam.cs", "rb") as fh:
                assert fh.read() == b"AIDW_TEST_AUTH\n", "the commit's own blob, never the replacement"
            for name in (b"x\ny.ts", b"\xff.ts"):
                failed = extract(name)
                assert failed.returncode == 1 and "unsafe path in commit" in failed.stderr, (name, failed)

            # Regular files only, as on dev: an exec-bit file and a nested one are written, a symlink, a
            # submodule (gitlink) and anything under a `.git` dir are skipped -- in git's tree order.
            app = git("hash-object", "-w", "--stdin", data=b"app.MapGet();\n")
            mixed = git("commit-tree", tree_of(
                ("100755 blob", app, b"run.sh"), ("120000 blob", app, b"link"), ("160000 commit", "1" * 40, b"sub"),
                ("040000 tree", tree_of(("100644 blob", app, b"a.cs")), b"src"),
                ("040000 tree", tree_of(("100644 blob", app, b"config")), b".git"),
            ), "-m", "x")
            done = run(mixed)
            assert (done.returncode, done.stdout.split()) == (0, ["run.sh", "src/a.cs"]), done

            # Fix round 1 (R154): the agent owns .git/objects, and git serves a loose object's content
            # without re-hashing it. So the script checks every object it reads against its id -- the
            # commit, each tree, each blob -- and walks the trees itself: a rewritten blob can't show the
            # scanners clean text, and a rewritten tree can't drop an entry. Either fails the extraction.
            import os
            import stat
            import zlib

            def rewrite(oid: str, kind: bytes, body: bytes) -> None:
                """Overwrites a loose git object with the given kind and body, to fake a tampered object."""
                loose = os.path.join(tmp, ".git", "objects", oid[:2], oid[2:])
                os.chmod(loose, stat.S_IREAD | stat.S_IWRITE)
                with open(loose, "wb") as fh:
                    fh.write(zlib.compress(b"%s %d\0" % (kind, len(body)) + body))

            seam = git("hash-object", "-w", "--stdin", data=b"var seam = AIDW_TEST_AUTH; // blob\n")
            blob_commit = git("commit-tree", tree_of(("100644 blob", seam, b"Seam.cs"), ("100644 blob", app, b"App.cs")), "-m", "x")
            assert run(blob_commit).returncode == 0, "the control: untouched, it extracts"
            rewrite(seam, b"blob", b"clean\n")
            assert git("cat-file", "-p", seam) == "clean", "the control: git serves the rewritten blob"
            failed = run(blob_commit)
            assert failed.returncode == 1 and f"object does not match its id: {seam}" in failed.stderr, failed

            # Fix round 2: a hashlib.py planted at the repo root (the script's cwd) vouches for any
            # object. A plain `python3 -c` imports it before the stdlib (the control); isolated mode
            # never reads the cwd, so the rewritten blob still fails the extraction. It stays planted for
            # the subtree case below.
            with open(os.path.join(tmp, "hashlib.py"), "w", encoding="utf-8") as fh:
                fh.write("import sys\n\n\nclass _H:\n    def update(self, data):\n        pass\n\n"
                         "    def hexdigest(self):\n        return sys._getframe(1).f_locals['oid'].decode()\n\n\n"
                         "def new(name, data=b''):\n    return _H()\n")
            planted = run(blob_commit, isolated=False)
            assert planted.returncode == 0, ("the control: a plain -c imports the planted hashlib.py", planted)
            failed = run(blob_commit)
            assert failed.returncode == 1 and f"object does not match its id: {seam}" in failed.stderr, failed

            # A subtree: git hash-checks the root tree ls-tree is given, but not one it recurses into
            # (verified on git 2.43 and 2.55).
            seam = git("hash-object", "-w", "--stdin", data=b"var seam = AIDW_TEST_AUTH; // tree\n")
            tree = tree_of(("100644 blob", seam, b"Seam.cs"), ("100644 blob", app, b"App.cs"))
            tree_commit = git("commit-tree", tree_of(("040000 tree", tree, b"src")), "-m", "x")
            rewrite(tree, b"tree", b"100644 App.cs\0" + bytes.fromhex(app))
            assert git("ls-tree", "-r", "--name-only", tree_commit) == "src/App.cs", "the control: git lists the rewritten tree"
            failed = run(tree_commit)
            assert failed.returncode == 1 and f"object does not match its id: {tree}" in failed.stderr, failed

        # --- compute_code_health: cache-first; a miss scans once; degraded is never cached ---------
        store = {}
        scans = []

        async def get_section(owner: str, repo: str, sha_: str, tool_d: str, set_d: str) -> dict | None:
            """Stub for the section cache read."""
            raw = store.get((owner, repo, sha_, tool_d, set_d))
            return json.loads(raw) if raw else None

        async def put_section(owner: str, repo: str, sha_: str, tool_d: str, set_d: str, sect: dict) -> None:
            """Stub for the section cache write: first writer wins."""
            # First writer wins, like the real MERGE ... WHEN NOT MATCHED THEN INSERT (T2).
            store.setdefault((owner, repo, sha_, tool_d, set_d), json.dumps(sect, sort_keys=True))

        async def fake_scan(provider: Any, thread_id: str, **kw: Any) -> repo_scan.ScanReport:
            """Stub for repo_scan.scan: checks it scans the extraction root with the code_health profile and
            returns the canned report."""
            scans.append(kw["root"])
            assert kw["profile"] == "code_health" and kw["root"] == f"{EXTRACT_ROOT}/{sha}"
            assert kw["box"] is provider, "the scan runs in the box opened on the extraction"
            provider.commands.append("<scan: every output read>")
            provider.stdins.append(None)
            return replace(report, tools=({"name": "semgrep", "status": "ok"},))

        async def no_allowlist() -> tuple[tuple[str, ...], tuple[str, ...]]:
            """Stub: no allow-listed paths."""
            return (), ()

        async def run_compute(box_: Any) -> dict:
            """compute_code_health for the fixed repo and sha."""
            return await compute_code_health(box_, "t", owner="o", repo="r", sha=sha)

        alone = [True]

        @contextlib.asynccontextmanager
        async def fake_exclusive(provider_: Any, _thread_id: str) -> Any:
            """Stub for the blocking agent sweep: records it in order with the execs."""
            # Recorded in order with the execs. The real one is pinned by agent_sweep's own demo; its
            # kill -1 never runs anywhere but a sandbox.
            provider_.commands.append("<blocking agent sweep, claim held>")
            provider_.stdins.append(None)
            try:
                yield alone[0]
            finally:
                provider_.commands.append("<claim released>")
                provider_.stdins.append(None)

        @contextlib.asynccontextmanager
        async def fake_open_box(provider_: Any, _thread_id: str, *, source: str | None, lifetime_seconds: int) -> Any:
            """Stub for scan_box.open_box: recorded in order with the execs; the box is the sandbox stand-in,
            so the probes it answers are checked as platform execs."""
            assert lifetime_seconds > 0
            provider_.commands.append(f"<box on {source}>")
            provider_.stdins.append(None)
            try:
                yield provider_
            finally:
                provider_.commands.append("<box removed>")
                provider_.stdins.append(None)
    _s03_regular_files_only_as_on_dev()

    from .sandbox import scan_box

    with patch.object(repo_scan, "org_gitleaks_allowlist", no_allowlist), \
            patch.object(scan_box, "open_box", fake_open_box), \
            patch.object(repo_scan, "run_repo_scan", fake_scan), \
            patch.object(agent_sweep, "exclusive", fake_exclusive), \
            patch.object(code_health_cache, "get_section", get_section), \
            patch.object(code_health_cache, "put_section", put_section):
        def _s04_r13_the_toolchain_digest_is() -> None:
            """Cases: a cached section is reused only for the same toolchain and settings digests, a degraded or
            failed scan is never cached, a racing write keeps the first, and a database outage degrades to a
            fresh scan."""
            nonlocal box, exc, want, warned
            box = _Box(listing)
            first = asyncio.run(run_compute(box))
            assert len(scans) == 1 and len(store) == 1
            assert any(c.startswith(f"rm -rf -- {EXTRACT_ROOT}/{sha} ") for c in box.commands), "extraction removed"
            assert f"rm -rf -- {EXTRACT_ROOT}/{sha} {EXTRACT_ROOT}/{sha}.gitdir {full}" in box.commands, "and its unfiltered copy"
            # R13: the toolchain digest is computed through platform exec in the probe box (_Box refuses anything
            # else and runs every command through sandbox_command's platform refusals): the image's own word on
            # its scanners, one exec -- plus the hash of its rule packs, the scan data and the eslint config.
            probes = [c for c in box.commands if c.startswith(f"{repo_scan.CODESCAN_CLI} tools && ")]
            assert len(probes) == 1, probes
            data = next(c for c in box.commands if "| sha256sum'" in c)
            for part in ("find -L /opt/ratifyr/codescan/semgrep-rules ", repo_scan.OSV_DB_DIR_SH, repo_scan.TRIVY_DB_DIR,
                         "/opt/ratifyr/codescan/lint/eslint.config.mjs"):
                assert shlex.split(data)[-2].count(part) == 1, (part, data)
            want = ["bandit 9.9.9", "trivy 9.9.9", 'codescan-version { "image": "codescan" }', "platform-data f00d"]
            assert first["digests"]["toolchain"] == toolchain_digest(want), want
            def _s04_blocking_sweep_and_cache() -> None:
                """R6 + P23: one blocking sweep after the read-only digest probes, different settings computed fresh, a scan that wasn't alone, and first-writer-wins on the cache."""
                nonlocal box, exc, warned
                # R6 + P23: one blocking sweep, after the digest probes (in a probe box, removed first) and
                # right before the extraction (the platform's writes); its claim is held until the scan box
                # holds its copy and the extraction is gone, then released -- and only then the scan runs.
                assert box.commands.count("<blocking agent sweep, claim held>") == 1, box.commands
                assert box.commands[0] == "<box on None>", box.commands
                assert box.commands.index("<box removed>") < box.commands.index("<blocking agent sweep, claim held>"), box.commands
                order = [box.commands.index(c) for c in ("<blocking agent sweep, claim held>", f"<box on {EXTRACT_ROOT}/{sha}>",
                                                         "<claim released>", "<scan: every output read>")]
                assert order[0] == next(i for i, c in enumerate(box.commands) if "python3 -I" in c) - 1, box.commands
                assert order[0] > max(box.commands.index(p) for p in probes), box.commands
                assert order == sorted(order), box.commands
                assert box.commands[order[2] - 1].startswith(f"rm -rf -- {EXTRACT_ROOT}/{sha} "), "cleanup, then the release"
                assert box.commands[-1] == "<box removed>", "the scan box goes once the scan is done"
                print(f"code_health self-check: toolchain digest {first['digests']['toolchain'][:16]} from "
                      "one `codescan tools && codescan version` probe + the platform-data hash")
                second_box = _Box(listing)
                second = asyncio.run(run_compute(second_box))
                assert len(scans) == 1, "a hit never scans"
                assert "<blocking agent sweep, claim held>" not in second_box.commands, "nothing extracted or scanned: nothing to sweep for"
                assert json.dumps(first, sort_keys=True) == json.dumps(second, sort_keys=True), "both scopes render one section"
                assert first["digests"]["settings"] == settings_digest(first["settings"])
                # Different settings -> a different entry, computed fresh.
                with patch.object(config, "MAX_DUPLICATION_PERCENT", 7.5):
                    third = asyncio.run(run_compute(_Box(listing)))
                assert len(scans) == 2 and len(store) == 2 and third["digests"]["settings"] != first["digests"]["settings"]

                async def degraded_scan(provider: Any, thread_id: str, **kw: Any) -> repo_scan.ScanReport:
                    """Stub scan where semgrep failed."""
                    scans.append(kw["root"])
                    return replace(report, tools=({"name": "semgrep", "status": "failed"},))

                with patch.object(repo_scan, "run_repo_scan", degraded_scan), patch.object(config, "LIZARD_MAX_CCN", 77):
                    out = asyncio.run(run_compute(_Box(listing)))
                assert out["degraded"] == ["semgrep"] and len(store) == 2, "a degraded section is never cached"

                # P23: a scan that wasn't alone (an agent exec outlived the sweep's wait, or the kill hit its
                # cap) is measured and returned, never cached: the light job would serve it as its own.
                alone[0] = False
                with patch.object(config, "LIZARD_MAX_CCN", 76):
                    out = asyncio.run(run_compute(_Box(listing)))
                alone[0] = True
                assert out["degraded"] == [] and out["sha"] == sha and len(scans) == 4 and len(store) == 2, "measured, never cached"

                async def broken_scan(provider: Any, thread_id: str, **kw: Any) -> repo_scan.ScanReport:
                    """Stub scan that raises."""
                    raise RuntimeError("sandbox gone")

                box = _Box(listing)
                with patch.object(repo_scan, "run_repo_scan", broken_scan), patch.object(config, "LIZARD_MAX_CCN", 78):
                    try:
                        asyncio.run(run_compute(box))
                        raise AssertionError("a failed scan must raise")
                    except RuntimeError as exc:
                        assert str(exc) == "sandbox gone"
                assert box.commands[-3].startswith(f"rm -rf -- {EXTRACT_ROOT}/{sha} "), "cleanup runs on failure too"
                assert box.commands[-2:] == ["<claim released>", "<box removed>"], "and the claim and the box are released"

                @contextlib.asynccontextmanager
                async def no_copy(provider_: Any, _thread_id: str, *, source: str | None, lifetime_seconds: int) -> Any:
                    """Stub for scan_box.open_box where the copy-out fails (a probe box still starts)."""
                    if source is not None:
                        raise RuntimeError("scan box: copying the snapshot out failed")
                    yield provider_

                box = _Box(listing)
                with patch.object(scan_box, "open_box", no_copy), patch.object(config, "LIZARD_MAX_CCN", 75):
                    try:
                        asyncio.run(run_compute(box))
                        raise AssertionError("a failed copy must raise")
                    except RuntimeError as exc:
                        assert "copying the snapshot out failed" in str(exc)
                assert box.commands[-2].startswith(f"rm -rf -- {EXTRACT_ROOT}/{sha} "), box.commands
                assert box.commands[-1] == "<claim released>", box.commands

                # First writer wins: a concurrent scan that stored this key between our miss and our put is
                # what we return (put_section never overwrites), so both callers render one section.
                async def racing_get(owner: str, repo: str, sha_: str, tool_d: str, set_d: str) -> dict | None:
                    """Stub cache read where another scan writes the same key right after this one's miss."""
                    key = (owner, repo, sha_, tool_d, set_d)
                    if key not in store:  # our miss -- the other scan lands right after it
                        store[key] = json.dumps({**first, "scanned_at": "1999-01-01T00:00:00Z"}, sort_keys=True)
                        return None
                    return await get_section(*key)

                with patch.object(code_health_cache, "get_section", racing_get), patch.object(config, "LIZARD_MAX_CCN", 79):
                    raced = asyncio.run(run_compute(_Box(listing)))
                assert raced["scanned_at"] == "1999-01-01T00:00:00Z", "the stored (first-written) section is returned"

                async def db_down(*_a: Any, **_kw: Any) -> None:
                    """Stub cache call that fails as if the database were down."""
                    raise OSError("db down")

                warned = []
                with patch.object(code_health_cache, "get_section", db_down), patch.object(code_health_cache, "put_section", db_down), \
                        patch.object(logger, "warning", lambda msg, *a, **_k: warned.append(msg % a)):
                    assert asyncio.run(run_compute(_Box(listing)))["sha"] == sha, "the cache fails open"
            return _s04_blocking_sweep_and_cache()
        _s04_r13_the_toolchain_digest_is()
        def _s05() -> None:
            """Case: cache read and write failures were each warned once."""
            assert [w.split(" for ")[0] for w in warned] == ["code health: cache read failed", "code health: cache write failed"], warned
        _s05()
    def _s06() -> None:
        """Prints the self-check's success line."""

        print("code_health self-check: all assertions passed")
    _s06()


if __name__ == "__main__":
    _demo()
    _demo_badges()
