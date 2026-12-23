"""code.design_tokens and code.responsive_widths: the sandbox half of codescan's design_static_checks, which
holds every rule. This module works out what a run changed, reads those files and judges the result.

Everything is judged against the run's own snapshot (`state["design"]`), never the live DB or the
repo's DESIGN.md: a model can't "fix" a violation by rewriting the tokens to match its code, and
design/tokens.css must stay what the snapshot renders to.

The files are sandbox-written, so untrusted: the rules run in a bounded host subprocess (`_judge`),
never on this process's event loop.

Offline self-check: `cd agent && uv run python -m src.gates.design_tokens_gate`.
"""

from __future__ import annotations

import asyncio
import json
import logging
import shlex
import sys
from collections.abc import Awaitable, Callable, Mapping, Sequence
from typing import Any, NamedTuple

from codescan import design_static_checks
from codescan.design_static_checks import FILE_SKIP_BYTES, RULE_COLORS, RULE_WIDTHS, STYLE_SUFFIXES, changed_lines

from .. import config, config_inventory, repo_design_settings, repo_scan, tech_stack_signals
from ..sandbox.provider import ExecResult, SandboxProvider
from ..text_truncate import truncate_middle
from .checks import CheckLog

logger = logging.getLogger(__name__)

FINDINGS_SHOWN = 40  # per check, in the feedback and the report; the rest are counted and their files named
_ALL_FILES_LISTING = "git ls-files && git ls-files --others --exclude-standard"
_TOKENS_EDITED = "design/tokens.css was edited; it is regenerated from DESIGN.md -- revert it"
_COLOR_LEAD = "These lines hardcode a color instead of using the design tokens:"
_WIDTH_LEAD = "These lines set a fixed width that overflows a phone screen:"


def _tokens_css(design: Mapping[str, Any] | None) -> tuple[str | None, str | None]:
    """(what design/tokens.css must hold, None), or (None, why the color and integrity checks are off).
    A snapshot with no `materialized` is a run that never reached minimal-code-to-green's pre-draft
    hook, so the repository may hold no tokens at all: off, never a failure."""
    if not design or not design.get("content"):
        return None, "this run has no DESIGN.md"
    if design.get("errors"):
        return None, "DESIGN.md has lint errors"
    materialized = design.get("materialized")
    if not materialized:
        return None, "design/tokens.css was not written this run"
    files = {key: rec["file"] for key, rec in (materialized.get("assets") or {}).items() if "file" in rec}
    return repo_design_settings.render_tokens_css(repo_design_settings.parse_design_md(design["content"]), files), None


def _capped(detail: str) -> str:
    """detail trimmed and cut to the verify-check detail budget, keeping its head and tail."""
    return truncate_middle(detail.strip(), config.AIDW_VERIFY_CHECK_DETAIL_HEAD_CHARS, config.AIDW_VERIFY_CHECK_DETAIL_TAIL_CHARS)


async def _judge(payload: dict[str, Any]) -> tuple[list[dict[str, Any]] | None, str]:
    """design_static_checks.run_check_hook in a host subprocess, bounded by the live repo-scan timeout
    and killed past it, or when the run is cancelled. (findings, ""), or (None, why there is no verdict)."""
    timeout = config.REPO_SCAN_TOOL_TIMEOUT_SECONDS
    process = await asyncio.create_subprocess_exec(
        sys.executable, "-I", design_static_checks.__file__, "--check-hook",
        stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE,
    )
    try:
        stdout, stderr = await asyncio.wait_for(process.communicate(json.dumps(payload).encode()), timeout)
    except asyncio.TimeoutError:
        return None, f"the file scan did not finish within {timeout}s"
    finally:
        if process.returncode is None:
            process.kill()
            await process.wait()
    if process.returncode:
        return None, f"the file scan exited {process.returncode}: {stderr.decode(errors='replace')}"
    try:
        return json.loads(stdout), ""
    except json.JSONDecodeError:
        return None, "the file scan printed no JSON"


def _feedback(lead: str, findings: Sequence[dict[str, Any]]) -> str:
    """The check's feedback: the lead line, then one line per finding (path, line, text and fix) up to
    FINDINGS_SHOWN, and a count of the rest with their files."""
    lines = [f"- {f['path']}:{f['line']}: {f['text']} -- {f['fix']}" for f in findings[:FINDINGS_SHOWN]]
    rest = findings[FINDINGS_SHOWN:]
    if rest:
        lines.append(f"- and {len(rest)} more in {', '.join(sorted({f['path'] for f in rest}))}")
    return "\n".join([lead, *lines])


class DesignScan(NamedTuple):
    """One pass of both static checks. `off`: why neither ran, before any exec. `tokens_off`: why colors
    and the tokens.css integrity check did not. `infra`: a listing or a read failed. `no_verdict`: the
    files were read and the rules gave no answer. Neither of those two is a failure of the code. `files`:
    how many were judged. `left_out`, `no_colors`: notes for the checks' rows."""

    off: str = ""
    tokens_off: str = ""
    infra: str = ""
    no_verdict: str = ""
    colors: Sequence[dict[str, Any]] = ()
    widths: Sequence[dict[str, Any]] = ()
    files: int = 0
    left_out: str = ""
    no_colors: str = ""


_Exec = Callable[[str, str], Awaitable[ExecResult]]


async def _list_changed_paths(exec_: _Exec, base: Any) -> tuple[str, dict[str, set[int] | None] | None, list[str]]:
    """(infra, changed, paths): the run's changed paths with their changed lines (`changed` is None when
    there is no start commit, so every listed file is judged whole); `infra` names a failed listing."""
    from .test_coverage_gate import _COMMIT_ID_RE, _change_listing_command

    has_base = isinstance(base, str) and bool(_COMMIT_ID_RE.fullmatch(base))
    listing = await exec_(_change_listing_command(shlex.quote(base)) if has_base else _ALL_FILES_LISTING, "platform")
    out = (listing.stdout or "").split("\n")  # as in added_lines: a \f in an added line is not a line break
    if not listing.ok or (has_base and "#untracked" not in out):
        return f"the change listing failed (exit {listing.returncode}): {listing.stderr or ''}", None, []
    changed: dict[str, set[int] | None] | None = None
    paths = [p.strip() for p in out]
    if has_base:
        cut = out.index("#untracked")
        changed = {**changed_lines("\n".join(out[:cut])), **dict.fromkeys(p for p in out[cut + 1:] if not p.startswith('"'))}
        paths = list(changed)
    return "", changed, paths


async def _read_texts(exec_: _Exec, read_paths: list[str]) -> tuple[str, dict[str, str | None]]:
    """(infra, texts): the files read as `agent:verify`, in packed batches; `infra` names a failed read."""
    from .test_coverage_gate import _pack

    def _read(batch: list[str]) -> str:
        """The shell command that prints each path in batch base64-encoded, marking a file over the size
        cap or missing as unreadable."""
        return config_inventory._read_command(batch, max_bytes=FILE_SKIP_BYTES)

    texts: dict[str, str | None] = {}
    for batch in _pack(read_paths, _read):
        result = await exec_(_read(batch), "agent:verify")
        stdout = result.stdout or ""
        if not result.ok or len(stdout.splitlines()) != len(batch):
            return f"reading the changed files failed (exit {result.returncode}): {result.stderr or ''}", texts
        texts.update(config_inventory._parse_reads(stdout, batch))
    return "", texts


async def _judge_files(
    files: dict[str, str], changed: dict[str, set[int] | None] | None, tokens_css: str | None, tokens_edited: bool,
) -> tuple[str, list[dict[str, Any]], list[dict[str, Any]]]:
    """(no_verdict, colors, widths) for the read files; an edited tokens.css leads the colors."""
    scope = None if changed is None else {p: None if (lines := changed[p]) is None else sorted(lines) for p in files}
    findings, no_verdict = await _judge({"files": files, "changed": scope, "tokens_css": tokens_css}) if files else ([], "")
    colors = [f for f in findings or [] if f["rule"] == RULE_COLORS]
    widths = [f for f in findings or [] if f["rule"] == RULE_WIDTHS]
    if tokens_edited:
        colors.insert(0, {"path": repo_design_settings.TOKENS_CSS_PATH, "line": 1, "text": _TOKENS_EDITED, "rule": RULE_COLORS,
                          "fix": "Restore the file; change colors in the design settings, never here."})
    return no_verdict, colors, widths


def _scan_notes(styled: int, judged: int, read: int, tokens_css: str | None) -> tuple[str, str]:
    """(left_out, no_colors): the notes the checks' rows carry."""
    left_out = no_colors = ""
    if judged < styled:
        left_out += f"; {styled - judged} file(s) skipped as tests, build output or vendored code"
    if read < judged:
        left_out += f"; {judged - read} file(s) not read (over {FILE_SKIP_BYTES} bytes or unreadable)"
    if tokens_css and "--color-" not in tokens_css:
        no_colors = "; DESIGN.md declares no colors, so color literals were not judged"
    return left_out, no_colors


async def scan_design_static(provider: SandboxProvider, thread_id: str, state: Mapping[str, Any] | None) -> DesignScan:
    """Both checks over the style-bearing files this run changed: the diff from `run_baseline_commit`
    plus untracked files whole, or every file when there is no start commit. A run with no `design` key
    in its state predates this feature and gets neither check: fresh runs always write the key, None
    when there is no DESIGN.md. Colors and the tokens.css integrity check need a materialized,
    error-free snapshot; widths only a UI stack. Every exec is bounded by the live repo-scan timeout: git
    is listed as the platform, the agent's files read as `agent:verify` (R5).

    The one scan path: the code gate (check_design_static), remediation's delta (design_finding_keys)
    and the e2e production boot (e2e_nodes._add_static_findings) all read this."""
    if state is None or "design" not in state:  # the key's presence, never its truth: None is a fresh run
        return DesignScan(off="this run started before these checks shipped")
    if not tech_stack_signals.tech_stack_has_ui_framework(state):  # type: ignore[arg-type]
        return DesignScan(off="this stack has no UI framework")
    tokens_css, tokens_off = _tokens_css(state.get("design"))
    tokens_off = tokens_off or ""

    async def _exec(command: str, runs_as: str) -> ExecResult:
        """Runs command in the sandbox as runs_as, bounded by the live repo-scan tool timeout."""
        return await provider.exec_in_sandbox(
            thread_id, command, timeout_seconds=config.REPO_SCAN_TOOL_TIMEOUT_SECONDS, runs_as=runs_as,
        )

    infra, changed, paths = await _list_changed_paths(_exec, state.get("run_baseline_commit"))
    if infra:
        return DesignScan(tokens_off=tokens_off, infra=_capped(infra))
    styled = [p for p in paths if p.lower().endswith(STYLE_SUFFIXES)]
    paths = sorted(p for p in styled if not design_static_checks.skipped_path(p))

    tokens_path = repo_design_settings.TOKENS_CSS_PATH
    infra, texts = await _read_texts(_exec, list(dict.fromkeys([*paths, *([tokens_path] if tokens_css else [])])))
    if infra:
        return DesignScan(tokens_off=tokens_off, infra=_capped(infra))
    files = {p: text for p in paths if (text := texts.get(p)) is not None}

    no_verdict, colors, widths = await _judge_files(
        files, changed, tokens_css, bool(tokens_css and texts.get(tokens_path) != tokens_css),
    )

    left_out, no_colors = _scan_notes(len(styled), len(paths), len(files), tokens_css)
    return DesignScan(tokens_off=tokens_off, no_verdict=no_verdict, colors=colors, widths=widths, files=len(files),
                      left_out=left_out, no_colors=no_colors)


async def check_design_static(
    provider: SandboxProvider, thread_id: str, state: Mapping[str, Any] | None, *, log: CheckLog,
) -> tuple[str, dict[str, Any]] | None:
    """scan_design_static as the code gate's rows, one per check, each noting any file left out. A scan
    with no verdict (`_judge`) is a skipped row, never a failure of the code. None = nothing to report;
    else (feedback, report)."""
    from .test_coverage_gate import CHECK_DESIGN_TOKENS, CHECK_RESPONSIVE_WIDTHS

    scan = await scan_design_static(provider, thread_id, state)
    if scan.off:
        log.skipped(CHECK_DESIGN_TOKENS, scan.off)
        log.skipped(CHECK_RESPONSIVE_WIDTHS, scan.off)
        return None
    if scan.tokens_off:
        log.skipped(CHECK_DESIGN_TOKENS, scan.tokens_off)
    if scan.infra:
        if not scan.tokens_off:
            log.infra(CHECK_DESIGN_TOKENS, scan.infra)
        log.infra(CHECK_RESPONSIVE_WIDTHS, scan.infra)
        return (
            f"The design and responsive checks could not run -- an infrastructure failure, not a problem in "
            f"your code: {scan.infra}",
            {"infra_error": "design_static_unavailable"},
        )
    feedback: list[str] = []
    report: dict[str, Any] = {}
    for check, key, found, lead, note in (
        (CHECK_DESIGN_TOKENS, "design_token_violations", scan.colors, _COLOR_LEAD, scan.left_out + scan.no_colors),
        (CHECK_RESPONSIVE_WIDTHS, "responsive_width_violations", scan.widths, _WIDTH_LEAD, scan.left_out),
    ):
        if check is CHECK_DESIGN_TOKENS and scan.tokens_off:
            continue
        if found:
            first = found[0]
            log.failed(check, f"{len(found)} finding(s), first: {first['path']}:{first['line']}: {first['text']}{note}")
            feedback.append(_feedback(lead, found))
            report[key] = list(found[:FINDINGS_SHOWN])
        elif scan.no_verdict:
            log.skipped(check, _capped(f"{scan.no_verdict}, so {scan.files} file(s) were not judged{note}"))
        else:
            log.passed(check, f"{scan.files} changed style-bearing file(s) clean{note}")
    return ("\n\n".join(feedback), report) if feedback else None


async def design_finding_keys(provider: SandboxProvider, thread_id: str, state: Mapping[str, Any] | None) -> frozenset[str]:
    """The repo-scan finding keys this run owns, for remediation's delta (remediation_gate._introduced_ids).
    The repo-scan tools judge the whole tree, and a baseline can't grade them: it predates
    design/tokens.css and is written once per repo, so legacy code would read as introduced. Owning one
    means what it means to the gate, so this asks the gate: a changed line of a UI run with the `design`
    key. Nothing counts when that can't be told. Parsed by the tools' own parser, so the keys agree."""
    scan = await scan_design_static(provider, thread_id, state)
    if scan.infra or scan.no_verdict:
        logger.warning("design findings not graded for thread %s: %s", thread_id, scan.infra or scan.no_verdict)
    raw = json.dumps([*scan.colors, *scan.widths])
    return frozenset(f.finding_key for rule in repo_scan.DESIGN_STATIC_RULES for f in repo_scan.parse_design_static(rule, raw)[0])


def _demo() -> None:
    """Offline self-check: every sandbox call goes through an in-memory fake."""
    import asyncio
    import base64
    import shutil
    import subprocess
    import tempfile
    from pathlib import Path
    from unittest.mock import patch

    from ..sandbox.provider import sandbox_command
    from .test_coverage_gate import VERIFY_CHECKS, VERIFY_GATE_ID

    assert design_static_checks.TOKENS_CSS_PATH == repo_design_settings.TOKENS_CSS_PATH
    assert design_static_checks.NAMED_COLORS | {"transparent", "currentcolor"} == repo_design_settings._NAMED_COLORS

    # What counts as the app's own source: a folder or file name deep in the app never hides it.
    for path in ("src/vendor/Card.tsx", "src/components/build/Card.tsx", "app/vendor/page.tsx", "src/app/coverage/page.tsx",
                 "apps/web/src/out/hero.css", "src/bin/x.tsx", "src/app/test/page.tsx", "src/e2e/Card.tsx",
                 "src/ui/brand.config.tsx", "src/components/prettier-card.tsx", "src/components/babel.tsx",
                 "app/test/page.tsx", "apps/web/src/dist/x.css", "src/test-results/page.tsx", "apps/out/hero.css"):
        assert not design_static_checks.skipped_path(path), path
    for path in ("node_modules/x.css", "apps/web/node_modules/x/y.css", "src/node_modules/x.css", "wwwroot/lib/bootstrap.css",
                 "apps/web/wwwroot/lib/b/c.css", "src/foo.test.tsx", "src/foo.spec.ts", "src/__tests__/a.tsx", "apps/api/obj/x.css",
                 "tests/fixture.html", "test/a.html", "e2e/a.ts", "apps/web/tests/e2e/login.page.ts", "apps/web/e2e/a.ts",
                 "Api.Tests/View.razor", "apps/api.Tests/x.cshtml", "dist/a.css", "apps/web/dist/a.css", "packages/ui/build/x.css",
                 "coverage/lcov-report/base.css", "apps/web/coverage/base.css", "vendor/x.js", "apps/api/bin/x.css", "out/index.html",
                 ".ai-dev-workflow/plan/wireframes/x.html", "test-results/a/index.html", "apps/web/test-results/a/index.html"):
        assert design_static_checks.skipped_path(path), path
    # The module's copies of repo_scan's non-application dirs and test-file globs, which it can't import.
    assert design_static_checks._NON_APPLICATION_DIRS == repo_scan._NON_APPLICATION_DIR_NAMES
    assert (design_static_checks._TEST_DIR_GLOBS, design_static_checks._TEST_FILE_GLOBS) == (
        repo_scan._BYPASS_TEST_DIR_GLOBS, repo_scan._BYPASS_TEST_FILE_GLOBS)

    class _Box:
        """Sandbox stand-in holding a file tree, the change listing (diff and untracked files) and
        optional forced answers for the listing and the reads."""
        def __init__(self, tree: dict[str, str], diff: str = "", untracked: tuple[str, ...] = (),
                     listing: ExecResult | None = None, read: ExecResult | None = None) -> None:
            """Keeps the fixture tree, listing and forced answers, and starts the read and git call logs
            empty."""
            self.tree, self.diff, self.untracked, self.listing, self.read = tree, diff, untracked, listing, read
            self.reads: list[list[str]] = []
            self.git: list[str] = []

        async def exec_in_sandbox(self, _t: str, command: str, *, runs_as: str, timeout_seconds: Any = None,
                                  **_kw: object) -> ExecResult:
            """Answers a read (as agent:verify, base64 per path, missing files marked) or a git listing
            (as platform, the whole tree or the diff plus untracked files), recording both; asserts the
            live scan timeout is used."""
            sandbox_command(command, runs_as=runs_as)  # classified, and past R2's refusals
            assert timeout_seconds == config.REPO_SCAN_TOOL_TIMEOUT_SECONDS, (command, timeout_seconds)  # never the 30s default
            if "base64 -w0" in command:
                assert runs_as == "agent:verify" and f"-gt {FILE_SKIP_BYTES} " in command, command
                paths = shlex.split(command.split("for f in ", 1)[1].split("; do ", 1)[0])
                self.reads.append(paths)
                if self.read is not None:
                    return self.read
                return ExecResult(0, "\n".join(
                    ":" + base64.b64encode(self.tree[p].encode()).decode() if p in self.tree else ":!" for p in paths
                ) + "\n", "")
            assert runs_as == "platform", command
            self.git.append(command)
            if self.listing is not None:
                return self.listing
            if command == _ALL_FILES_LISTING:
                return ExecResult(0, "".join(f"{p}\n" for p in self.tree), "")
            return ExecResult(0, self.diff + "\n#untracked\n" + "".join(f"{u}\n" for u in self.untracked), "")

    base = "a" * 40
    doc = "---\ncolors:\n  primary: '#b8422e'\n---\n# Brand\n"
    css = repo_design_settings.render_tokens_css(repo_design_settings.parse_design_md(doc), {})
    materialized = {"content": doc, "errors": [], "materialized": {"assets": {}, "tokens_css_sha256": "x"}}
    ui = {"app_scan": {"candidates": [{"app_class": "web"}]}}

    def _state(design: Any = materialized, baseline: Any = base) -> dict[str, Any]:
        """A run state for a UI stack with the given design record and start commit."""
        return {**ui, "design": design, "run_baseline_commit": baseline}

    def _run(box: _Box, state: Any) -> tuple[Any, dict[str, tuple[str, str]]]:
        """Runs check_design_static on the box and returns its result and the two check rows it recorded."""
        log = CheckLog(VERIFY_GATE_ID, VERIFY_CHECKS, strict=True)
        out = asyncio.run(check_design_static(box, "t", state, log=log))  # type: ignore[arg-type]
        rows = {r.id: (r.status, r.detail or "") for r in log.results()}
        assert list(rows) == ["code.design_tokens", "code.responsive_widths"], rows
        return out, rows

    def _hunk(path: str, line: int) -> str:
        """A one-line unified diff hunk adding line `line` to path."""
        return f"diff --git a/{path} b/{path}\n--- a/{path}\n+++ b/{path}\n@@ -{line},0 +{line} @@\n+x"

    predates = {**ui, "run_baseline_commit": base}
    failed = ExecResult(128, "", "fatal: bad object")

    def _s01_off() -> None:
        # Off: no state, no UI stack or a run from before these checks skips both, with the reason, before
        # any exec. A UI stack with no `design` key is that older run, however bad its CSS.
        """Self-check that no state, a non-UI stack or a run from before these checks skips both rows
        before any exec."""
        for state, why in ((None, "started before"), ({"design": materialized, "run_baseline_commit": base}, "no UI framework"),
                           (predates, "started before")):
            box = _Box({"a.css": ".a { color: red; width: 600px; }\n"}, _hunk("a.css", 1))
            out, rows = _run(box, state)
            assert out is None and not box.git and not box.reads, (out, box.git)
            assert all(s == "skipped" and why in d for s, d in rows.values()), rows

    def _s02_tokens_off() -> None:
        # A lint error, no snapshot and no materialization turn colors and integrity off; widths still run.
        """Self-check that a lint error, a missing snapshot or no materialisation turns the colour and
        integrity checks off while widths still run."""
        bad = "a.css"
        tree = {bad: ".a { color: red;\n  width: 600px; }\n"}
        for design, why in ((None, "no DESIGN.md"), ({"content": doc, "errors": ["x"]}, "lint errors"),
                            ({"content": doc, "errors": []}, "not written")):
            box = _Box(tree, _hunk(bad, 2))
            out, rows = _run(box, _state(design))
            assert rows["code.design_tokens"][0] == "skipped" and why in rows["code.design_tokens"][1], rows
            assert rows["code.responsive_widths"][0] == "failed", rows
            assert "design_token_violations" not in out[1] and box.reads == [[bad]], (out, box.reads)
        assert "design" in _state(None) and _state(None)["design"] is None, "the fresh no-DESIGN.md run above"

    def _s03_change() -> None:
        # The change: only changed lines of owned style files count, in one read with tokens.css.
        """Self-check that only changed lines of owned style files count, read in one batch with
        tokens.css."""
        tree = {
            "design/tokens.css": css,
            "app/a.css": ".a { color: red; }\n.b { color: blue; }\n",
            "app/new.tsx": '<div className="w-96 bg-[#123abc]" />\n',
            "app/a.test.tsx": '<div className="w-96" />\n',
            "dist/b.css": ".a { color: red; }\n",
            "app/x.less": ".c { color: tan; }\n",
            "README.md": "color: red\n",
        }
        diff = "\n".join([_hunk("app/a.css", 2), _hunk("app/a.test.tsx", 1), _hunk("dist/b.css", 1), _hunk("README.md", 1)])
        box = _Box(tree, diff, ("app/new.tsx", "app/x.less", '"app/q\\tuoted.css"'))
        out, rows = _run(box, _state())
        assert box.reads == [["app/a.css", "app/new.tsx", "app/x.less", "design/tokens.css"]], box.reads
        assert f"--attr-source={base} " in box.git[0], box.git
        found = [(f["path"], f["line"]) for f in out[1]["design_token_violations"]]
        assert found == [("app/a.css", 2), ("app/new.tsx", 1), ("app/x.less", 1)], found
        assert [(f["path"], f["line"]) for f in out[1]["responsive_width_violations"]] == [("app/new.tsx", 1)], out[1]
        assert rows["code.design_tokens"][0] == rows["code.responsive_widths"][0] == "failed", rows
        assert all("2 file(s) skipped" in detail for _, detail in rows.values()), rows
        assert out[0].startswith(_COLOR_LEAD) and _WIDTH_LEAD in out[0] and "app/a.css:2: .b { color: blue; }" in out[0], out[0]

    def _s04_moved() -> None:
        # A component moved into a feature folder named like output is still judged; a real test is not, and is counted.
        """Self-check that a component under a folder named like output is still judged, while a real test
        file is skipped and counted."""
        tree = {"design/tokens.css": css, "src/vendor/Card.tsx": '<div className="w-96 bg-[#123abc]" />\n',
                "src/foo.test.tsx": '<div className="w-96" />\n'}
        out, rows = _run(_Box(tree, "", ("src/vendor/Card.tsx", "src/foo.test.tsx")), _state())
        assert [f["path"] for f in out[1]["design_token_violations"] + out[1]["responsive_width_violations"]] == ["src/vendor/Card.tsx"] * 2
        assert "1 file(s) skipped" in rows["code.responsive_widths"][1], rows
        tree = {"design/tokens.css": css, "src/foo.test.tsx": '<div className="w-96" />\n'}
        out, rows = _run(_Box(tree, "", ("src/foo.test.tsx",)), _state())
        assert out is None and rows["code.responsive_widths"] == (
            "passed", "0 changed style-bearing file(s) clean; 1 file(s) skipped as tests, build output or vendored code"), rows

    def _s05_clean_and_integrity() -> None:
        # A clean change passes both, and an identical served copy of tokens.css is exempt.
        """Self-check that a clean change passes both checks, an identical served copy of tokens.css is
        exempt, and an edited or deleted tokens.css fails."""
        tree = {"design/tokens.css": css, "public/tokens.css": css, "app/c.css": ".c { color: var(--color-primary); }\n"}
        out, rows = _run(_Box(tree, "", ("public/tokens.css", "app/c.css")), _state())
        assert out is None and rows["code.design_tokens"][0] == rows["code.responsive_widths"][0] == "passed", rows

        # tokens.css integrity: edited or deleted fails, whether or not the diff names it, with the
        # asset's generated @font-face part of what the snapshot renders to.
        edited = {"design/tokens.css": css.replace("#b8422e", "#000000")}
        out, rows = _run(_Box(edited), _state())
        assert rows["code.design_tokens"][0] == "failed" and _TOKENS_EDITED in out[0], (rows, out)
        assert out[1]["design_token_violations"][0]["path"] == "design/tokens.css" and "responsive_width_violations" not in out[1]
        out, rows = _run(_Box({}), _state())
        assert rows["code.design_tokens"][0] == "failed" and _TOKENS_EDITED in out[0], rows
        fonted = ("---\ncolors:\n  primary: '#b8422e'\ntypography:\n  body:\n    fontFamily: Inter\n---\n"
                  '## Brand Assets\n[font: "Inter" 400](https://x.test/i.woff2)\n')
        parsed = repo_design_settings.parse_design_md(fonted)
        files = {a.key: f"{a.key}.woff2" for a in parsed.assets}
        assert files, "fixture must declare a font asset"
        fonted_css = repo_design_settings.render_tokens_css(parsed, files)
        assert "@font-face" in fonted_css, fonted_css
        record = {"assets": {**{k: {"file": v, "sha256": "s"} for k, v in files.items()}, "gone": {"skipped": "x"}}}
        out, rows = _run(_Box({"design/tokens.css": fonted_css}), _state({"content": fonted, "errors": [], "materialized": record}))
        assert out is None and rows["code.design_tokens"][0] == "passed", (rows, out)

        # A DESIGN.md with no colors: tokens.css is still guarded, a literal is not judged, and the row says so.
        plain = "---\nspacing:\n  sm: 4px\n---\n"
        plain_css = repo_design_settings.render_tokens_css(repo_design_settings.parse_design_md(plain), {})
        out, rows = _run(_Box({"design/tokens.css": plain_css, "a.css": ".a { color: red; }\n"}, "", ("a.css",)),
                         _state({**materialized, "content": plain}))
        assert out is None and "not judged" in rows["code.design_tokens"][1], rows

    def _s06_listing() -> None:
        # No start commit: every file, every line. A short id is no start commit either.
        """Self-check that with no full start commit every file and every line is judged."""
        tree = {"design/tokens.css": css, "old.css": ".a { color: red; }\n", "b.png": "x"}
        for baseline in (None, "", "main", "abc123"):
            box = _Box(tree)
            out, rows = _run(box, _state(baseline=baseline))
            assert box.git == [_ALL_FILES_LISTING] and box.reads == [["design/tokens.css", "old.css"]], (box.git, box.reads)
            assert [f["path"] for f in out[1]["design_token_violations"]] == ["old.css"], out

        # A file past the read cap (`:!`) is left out and named in the row, never a failure.
        out, rows = _run(_Box({"design/tokens.css": css}, "", ("big.css",)), _state())
        assert out is None and rows["code.responsive_widths"][0] == "passed" and "1 file(s) not read" in rows["code.responsive_widths"][1], rows

        # A long list: the feedback and report stop at the cap and name every other file.
        many = {"design/tokens.css": css, "a.css": "\n".join(f".a{i} {{ color: red; }}" for i in range(FINDINGS_SHOWN)),
                "b.css": ".b { color: red; }\n"}
        out, rows = _run(_Box(many, "", ("a.css", "b.css")), _state())
        assert len(out[1]["design_token_violations"]) == FINDINGS_SHOWN and "- and 1 more in b.css" in out[0], out[0][-200:]
        assert f"{FINDINGS_SHOWN + 1} finding(s)" in rows["code.design_tokens"][1], rows

    def _s07_no_verdict() -> None:
        # No verdict from the scan: killed past the live timeout, both rows skipped with the reason, the
        # lap unharmed -- never a failure of the code. tokens.css integrity needs no scan and still judges.
        """Self-check that a scan killed past the live timeout skips both rows with the reason, never
        failing the code, while tokens.css integrity still judges."""
        tree = {"design/tokens.css": css, "a.css": ".a { color: red; width: 600px; }\n"}
        with patch.object(config, "REPO_SCAN_TOOL_TIMEOUT_SECONDS", 0):
            assert asyncio.run(_judge({"files": {}})) == (None, "the file scan did not finish within 0s")
            out, rows = _run(_Box(tree, "", ("a.css",)), _state())
            assert out is None and all(s == "skipped" and "did not finish within 0s, so 1 file(s)" in d for s, d in rows.values()), rows
            edited_tree = {**tree, "design/tokens.css": "edited"}
            out, rows = _run(_Box(edited_tree, "", ("a.css",)), _state())
        assert rows["code.design_tokens"][0] == "failed" and rows["code.responsive_widths"][0] == "skipped", rows
        assert list(out[1]) == ["design_token_violations"] and len(out[1]["design_token_violations"]) == 1, out
        verdict, why = asyncio.run(_judge({"files": {"a.css": 5}}))  # a real crash of the module, not a fake
        assert verdict is None and why.startswith("the file scan exited 1: ") and "TypeError" in why, why
        assert asyncio.run(_judge({"files": {"a.css": ".a { width: 600px; }"}, "changed": {"a.css": [1]}}))[0][0]["line"] == 1

    def _s08_infra() -> None:
        # A failed exec is infra, on the rows that were going to run.
        """Self-check that a failed or malformed listing exec is an infra result on the rows that were
        going to run."""
        out, rows = _run(_Box({}, listing=failed), _state())
        assert out[1] == {"infra_error": "design_static_unavailable"} and "bad object" in out[0], out
        assert rows["code.design_tokens"][0] == rows["code.responsive_widths"][0] == "infra", rows
        out, rows = _run(_Box({}, listing=ExecResult(0, "no marker\n", "")), _state())
        assert out[1] == {"infra_error": "design_static_unavailable"}, out
        out, rows = _run(_Box({}, listing=failed), _state(None))
        assert rows["code.design_tokens"][0] == "skipped" and rows["code.responsive_widths"][0] == "infra", rows
        out, rows = _run(_Box({"design/tokens.css": css}, read=ExecResult(0, "", "")), _state())
        assert out[1] == {"infra_error": "design_static_unavailable"}, "a short read is never a clean read"
        noisy = ExecResult(128, "", "head " + "x" * 20_000 + " tail")
        out, rows = _run(_Box({}, listing=noisy), _state())
        limit = config.AIDW_VERIFY_CHECK_DETAIL_HEAD_CHARS + config.AIDW_VERIFY_CHECK_DETAIL_TAIL_CHARS + 200
        assert len(rows["code.responsive_widths"][1]) < limit and len(out[0]) < limit + 200, len(out[0])
        assert "head" in out[0] and out[0].endswith(" tail"), "both ends survive"

    def _s09_shell() -> None:
        # The size guard in a real shell: over the cap reads as unreadable, a missing file too, one line each.
        """Self-check of the read command's size guard in a real shell: a file over the cap and a missing
        file each read as unreadable, one line each."""
        if shutil.which("sh"):
            with tempfile.TemporaryDirectory() as root:
                (Path(root) / "small.css").write_text("x", encoding="utf-8")
                (Path(root) / "big.css").write_text("x" * 9, encoding="utf-8")
                listed = ["small.css", "big.css", "gone.css"]
                ran = subprocess.run(["sh", "-c", config_inventory._read_command(listed, ".", max_bytes=8)],
                                     cwd=root, capture_output=True, text=True, check=True)
                assert config_inventory._parse_reads(ran.stdout, listed) == {
                    "small.css": "x", "big.css": None, "gone.css": None}, ran.stdout

    def _s10_scan() -> None:
        # The scan's own verdicts, which e2e reads without any rows: no verdict and no listing are named, and
        # are not findings.
        """Self-check of scan_design_static's own verdicts, which e2e reads without check rows: off,
        findings, infra and no verdict."""
        def _scan(box: _Box, state: Any) -> DesignScan:
            """Runs scan_design_static on the box for state."""
            return asyncio.run(scan_design_static(box, "t", state))  # type: ignore[arg-type]

        tree = {"design/tokens.css": css, "a.css": ".a { color: red; width: 600px; }\n"}
        assert _scan(_Box(tree), None).off and _scan(_Box(tree), predates).off and _scan(_Box(tree), {"design": None}).off
        clean = _scan(_Box(tree, _hunk("a.css", 1)), _state())
        assert [f["rule"] for f in (*clean.colors, *clean.widths)] == [RULE_COLORS, RULE_WIDTHS] and not clean.infra and not clean.no_verdict, clean
        assert _scan(_Box({}, listing=failed), _state()).infra and not _scan(_Box({}, listing=failed), _state()).colors
        with patch.object(config, "REPO_SCAN_TOOL_TIMEOUT_SECONDS", 0):
            late = _scan(_Box(tree, "", ("a.css",)), _state())
        assert "did not finish" in late.no_verdict and not late.widths and not late.colors, late
        with tempfile.TemporaryDirectory() as root:  # exit 0, and something other than the module's JSON
            (Path(root) / "noise.py").write_text("print('not json')", encoding="utf-8")
            with patch.object(design_static_checks, "__file__", str(Path(root) / "noise.py")):
                assert asyncio.run(_judge({"files": {}})) == (None, "the file scan printed no JSON")

    def _s11_keys() -> None:
        # Remediation's delta: the keys of the findings the gate owns, in the repo-scan tools' own terms.
        """Self-check that design_finding_keys returns exactly the keys of the findings on changed lines,
        in the repo-scan tools' own terms."""
        legacy = {"design/tokens.css": css, "app/old.css": ".o { color: red; }\n.n { color: blue; }\n", "app/new.css": ".w { width: 600px; }\n"}
        whole = json.dumps(design_static_checks.run_check_hook({"files": legacy, "changed": None, "tokens_css": css}))
        by_line = {(f.file, f.line): f.finding_key for rule in repo_scan.DESIGN_STATIC_RULES for f in repo_scan.parse_design_static(rule, whole)[0]}
        keys = asyncio.run(design_finding_keys(_Box(legacy, _hunk("app/old.css", 2), ("app/new.css",)), "t", _state()))  # type: ignore[arg-type]
        assert keys == {by_line["app/old.css", 2], by_line["app/new.css", 1]} and by_line["app/old.css", 1] not in keys, (keys, by_line)
        assert not asyncio.run(design_finding_keys(_Box(legacy), "t", _state())), "nothing changed: nothing owned"  # type: ignore[arg-type]
        for state in (predates, {"design": materialized, "run_baseline_commit": base}, None):
            assert not asyncio.run(design_finding_keys(_Box(legacy, _hunk("app/old.css", 2)), "t", state)), state  # type: ignore[arg-type]
        colors_off = asyncio.run(design_finding_keys(_Box(legacy, _hunk("app/old.css", 2), ("app/new.css",)), "t", _state(None)))  # type: ignore[arg-type]
        assert colors_off == {by_line["app/new.css", 1]}, "no DESIGN.md: a color has no token to become, as at the gate"
        assert not asyncio.run(design_finding_keys(_Box({}, listing=failed), "t", _state())), "no listing: nothing counts"  # type: ignore[arg-type]

    _s01_off()
    _s02_tokens_off()
    _s03_change()
    _s04_moved()
    _s05_clean_and_integrity()
    _s06_listing()
    _s07_no_verdict()
    _s08_infra()
    _s09_shell()
    _s10_scan()
    _s11_keys()

    print("design_tokens_gate self-check: all assertions passed")


if __name__ == "__main__":  # pragma: no cover -- cd agent && uv run python -m src.gates.design_tokens_gate
    from src.gates.design_tokens_gate import _demo as _packaged_demo

    _packaged_demo()
