"""P3's deterministic diagram-validation gate: renders every ImplementationPlan.diagrams entry to
SVG via the mermaid CLI (`mmdc`) inside the sandbox, using rendering itself as the syntax check --
a non-zero exit is a concrete, machine-checkable failure fed back to the draft node, exactly like
every other deterministic_verify in this pipeline. Never trusts the LLM's own claim that Mermaid
source is valid.

Known limitation, stated plainly: mmdc needs a headless Chromium (via Puppeteer) inside the
sandbox image (agent/sandbox-image/Dockerfile installs it) -- this is a heavier, more
failure-prone dependency than any other gate in this pipeline, and unlike brownfield-baseline/P1/P2's gates, this
one has not been exercised against a rebuilt sandbox image end-to-end. A render failure caused by
a broken/missing Chromium install (not a real diagram syntax problem) is distinguished from a
genuine syntax failure where possible (see _looks_like_infra_failure) so it can be surfaced
differently, but this distinction itself is unverified in practice.
"""

from __future__ import annotations

import logging
import re
import shlex
from collections.abc import Mapping
from typing import TYPE_CHECKING, Any, Callable

import json

from .. import (
    access_matrix, access_rules, chat_model, config, git_ops, repo_files, session_store, spec_ledger, workflow_persistence,
)
from ..sandbox.provider import SandboxProvider
from ..schemas import AccessRulesFile
from ..schemas import presence_values as _presence_values
from . import write_scope_gate
from .checks import Check, CheckLog
from .diagram_render_checks import (
    MERMAID_PUPPETEER_CONFIG_PATH,
    MERMAID_SYNTAX_MARKERS as _MERMAID_SYNTAX_MARKERS,
    RenderOutcome as DiagramRenderOutcome,
    build_mmdc_argv,
    classify_render_output,
    looks_like_infra_failure as _looks_like_infra_failure,
    mermaid_error_summary as _mermaid_error_summary,
)
from .wireframe_linkage_checks import (
    MAX_WIREFRAME_BYTES,
    SAFE_DIAGRAM_NAME_RE,
    _LIVE_STATUSES,
    ac_id_existence_kind_problems,
    check_ac_id_citation,
    check_dangling_visual_retirement,
    check_manifest_orphans,
    check_plan_removal_demand,
    check_plan_step_coverage_and_rework,
    check_plan_step_wireframe_coverage,
    check_removes_ids_validity,
    check_ui_wireframe_coverage,
    check_wireframe,
    check_wireframe_ac_ids,
    check_wireframe_has_ac_ids,
    reopened_or_changed_ac_ids as _reopened_or_changed_ac_ids,
)
from .wireframe_testid_checks import check_wireframe_testids, required_testids, touched_ac_ids

if TYPE_CHECKING:
    from ..graph import VerificationResult

logger = logging.getLogger(__name__)

DIAGRAMS_DIR = ".ai-dev-workflow/plan/diagrams"
WIREFRAMES_DIR = ".ai-dev-workflow/plan/wireframes"
# The work tree's absolute path in the sandbox (an image fact: the launcher cds there).
_TREE = "/workspace/repo"

# File-based-editing plan, Part 2 sect. 1: the model's own scratch sandbox, edited directly with
# real file tools across draft/audit laps -- mirrors Part 1's DRAFT_SPEC_PATH sketchpad, one level
# up (a directory of files, since plan's content -- steps + a manifest + raw wireframe/diagram
# sources -- doesn't fit one JSON file the way specification's does without re-introducing the
# same up-to-180KB-of-escaped-HTML corruption risk this design exists to avoid).
DRAFT_DIR = ".ai-dev-workflow/plan/_draft"
DRAFT_STEPS_PATH = f"{DRAFT_DIR}/steps.json"
DRAFT_MANIFEST_PATH = f"{DRAFT_DIR}/manifest.json"
DRAFT_WIREFRAMES_DIR = f"{DRAFT_DIR}/wireframes"
DRAFT_DIAGRAMS_DIR = f"{DRAFT_DIR}/diagrams"
# Auth Phase 2 (P5): this ticket's access-rule changes (schemas.AccessRulesFile). Verify resolves
# them against the DB prior and never writes the file back.
DRAFT_ACCESS_RULES_PATH = f"{DRAFT_DIR}/access-rules.json"


def wireframe_preview_url(owner: str, repo: str, branch: str, screen: str) -> str:
    """Rendered-HTML preview link for a committed wireframe. GitHub shows an .html blob as source;
    html-preview.github.io fetches the blob and renders it. Pure, so plan.md's link is testable."""
    return (
        "https://html-preview.github.io/?url="
        f"https://github.com/{owner}/{repo}/blob/{branch}/{WIREFRAMES_DIR}/{screen}.html"
    )

# MAX_WIREFRAME_BYTES/check_wireframe (wireframe byte-size/forbidden-pattern content check) moved
# to gates/wireframe_linkage_checks.py (2026-09-29, Task 9) -- imported above, along with
# SAFE_DIAGRAM_NAME_RE (also used by _render_one below for diagram names) -- so
# check-plan-schema-stop.mjs can shell out to the REAL implementation instead of a hand-ported JS
# copy. See that module's own docstring for the full reasoning.
#
# check_dangling_visual_retirement also moved there (2026-09-30, Task 12, imported above) --
# check-plan-citations-stop.mjs now shells out to it too (a plain miss from hook coverage before,
# not a deliberate exclusion).


def _spec_changed_this_run(ledger_entries: list[dict[str, Any]], run_id: str) -> bool:
    """File-based-editing plan, Part 2 sect. 6: did THIS run genuinely change the spec (US/AC
    content), scoped to `EntryKind in ("user_story", "acceptance_criterion")` specifically --
    explicitly excludes `plan_step` entries (both kinds share one ledger file, Part 2 sect. 5) so a
    plan-only revision with no AC wording change never counts as "the spec changed" and force a
    diagram review that has nothing to do with it. Pure."""
    return any(
        e.get("kind") in ("user_story", "acceptance_criterion")
        and (e.get("first_seen_run_id") == run_id or e.get("last_revised_run_id") == run_id)
        for e in ledger_entries
    )


# _reopened_or_changed_ac_ids moved to gates/wireframe_linkage_checks.py (2026-09-30, Task 12,
# imported above as reopened_or_changed_ac_ids) so check-diagram-staleness-stop.mjs can compute
# the exact same per-item trigger set now that AIDW_RUN_ID (Task 5) makes `run_id` available to a
# Stop hook. _spec_changed_this_run above stays here, unchanged -- the BLANKET (er/architecture)
# trigger stays graph-side only; see that hook's own header for why.


def check_stale_visual_review(
    diagram_refs: list[dict[str, Any]],
    wireframe_refs: list[dict[str, Any]],
    prior_diagram_names: set[str],
    prior_wireframe_screens: set[str],
    ledger_entries: list[dict[str, Any]],
    run_id: str,
    bug_affected_ac_ids: set[str],
    diagrams_reviewed: list[dict[str, Any]],
    wireframes_reviewed: list[dict[str, Any]],
) -> list[str]:
    """File-based-editing plan, Part 2 sect. 6 (user decision 2026-09-16: full parity, no visual
    artifact may go stale silently) -- two trigger shapes, matched to what each kind has to scope
    by:

    - `er`/`architecture` (no ac_ids, whole-system view): BLANKET trigger -- if the spec changed
      at all this run, every PRE-EXISTING one must appear in `diagrams_reviewed`. Justified by
      count (typically one or two per project). A brand-new one is exempt, same as below: a
      ticket's first plan always "changed the spec" (every criterion is first seen this run), so
      without the exemption every first plan's own fresh ER diagram was demanded a staleness review.
    - `user_flow` diagrams and wireframes (both ac_ids-scoped): PER-ITEM trigger -- only a
      PRE-EXISTING item (already in the prior approved manifest; a brand-new one is exempt, its
      existence already proves it isn't stale) whose own cited ac_ids include one this run changed
      or bug-reopened must appear in `{diagrams,wireframes}_reviewed`. Scales to many items, unlike
      the blanket rule.

    Pure -- the mechanical `mermaid_source`/html diff-on-"revised" verification is a separate
    check (verify_plan_diagrams itself, which has the file content to diff).
    """
    reviewed_diagram_names = {r.get("name") for r in diagrams_reviewed}
    reviewed_wireframe_screens = {r.get("screen") for r in wireframes_reviewed}
    problems: list[str] = []

    if _spec_changed_this_run(ledger_entries, run_id):
        for d in diagram_refs:
            if (
                d.get("kind") in ("er", "architecture")
                and d.get("name") in prior_diagram_names
                and d.get("name") not in reviewed_diagram_names
            ):
                problems.append(
                    f"diagram {d.get('name')!r} was not reviewed even though the specification "
                    "changed this ticket -- confirm it's still accurate or revise it"
                )

    trigger_ac_ids = _reopened_or_changed_ac_ids(ledger_entries, run_id, bug_affected_ac_ids)
    problems += _unreviewed_cited_items(
        diagram_refs, wireframe_refs, prior_diagram_names, prior_wireframe_screens, reviewed_diagram_names,
        reviewed_wireframe_screens, trigger_ac_ids,
    )
    return problems


def _unreviewed_cited_items(
    diagram_refs: list[dict[str, Any]], wireframe_refs: list[dict[str, Any]], prior_diagram_names: set[str],
    prior_wireframe_screens: set[str], reviewed_diagram_names: set[Any], reviewed_wireframe_screens: set[Any],
    trigger_ac_ids: set[str],
) -> list[str]:
    """check_stale_visual_review's per-item trigger: each pre-existing user_flow diagram, then each
    pre-existing wireframe, that cites a criterion in `trigger_ac_ids` but is missing from its
    reviewed list."""
    problems: list[str] = []
    for d in diagram_refs:
        if d.get("kind") != "user_flow" or d.get("name") not in prior_diagram_names:
            continue
        if set(d.get("ac_ids") or []) & trigger_ac_ids and d.get("name") not in reviewed_diagram_names:
            problems.append(
                f"diagram {d.get('name')!r} cites a criterion that changed this run but was not "
                "reviewed -- confirm it's still accurate or revise it"
            )
    for wf in wireframe_refs:
        if wf.get("screen") not in prior_wireframe_screens:
            continue
        if set(wf.get("ac_ids") or []) & trigger_ac_ids and wf.get("screen") not in reviewed_wireframe_screens:
            problems.append(
                f"wireframe {wf.get('screen')!r} cites a criterion that changed this run but was "
                "not reviewed -- confirm it's still accurate or revise it"
            )
    return problems


def check_plan_linkage(
    plan_steps: list[dict[str, Any]],
    ledger_entries: list[dict[str, Any]],
    own_ac_ids: set[str],
    prior_steps_by_id: dict[str, dict[str, Any]],
    run_id: str | None = None,
) -> list[str]:
    """Pure both-direction US/AC <-> plan-step provenance check (the ledger is the authority):

    step side -- every step cites >=1 live AC id or is kind='infrastructure'; cited ids must
    exist, be acceptance criteria, and not ALL be retired (a step whose every criterion this
    Specification retires is a deleted feature's leftover and must be dropped); a NEW or CHANGED
    step (vs the prior approved plan) citing only completed criteria is rework the pipeline
    forbids -- verbatim carryovers are exempt because ticket mode requires restating them.

    coverage side -- every ELIGIBLE AC (this ticket's own, live, never delivered by a healthy
    run) is cited by >=1 step. Completed criteria need no step; this direction also defeats
    marking every step 'infrastructure' to dodge the step-side rule.

    removal side (user requirement 2026-08-31, brownfield/greenfield asymmetry): a criterion
    that was DELIVERED by an earlier healthy run (coded_run_id set) and RETIRED this round
    (last_revised_run_id == run_id) has real artifacts in the repo -- tests, implementation,
    UI, navigation -- so some step must name it (or its parent story) in `removes_ids`, and
    every removes_ids citation must resolve to a genuinely retired entry (a live id there is
    almost certainly ac_ids/removes_ids swapped). A criterion retired before anything was ever
    built (greenfield: no coded_run_id) demands NO removal step -- there is nothing to remove.
    run_id=None skips the demand direction (self-checks/legacy callers), never the validation.

    The removes_ids validity/demand halves and the coverage-side/rework-forbidden halves below are
    delegated to gates/wireframe_linkage_checks.py (2026-09-30, Task 12) -- check-plan-citations-
    stop.mjs shells out to the SAME functions, so this stays the one real implementation, not two
    independently-maintained copies. Only the step-side structural/existence/liveness checks stay
    inline here: they're already partly shared (ac_id_existence_kind_problems), and their OWN
    liveness-branching messages ("every cited criterion...drop it from the plan" / "cites X...which
    is/are retired or deferred") differ from what check_ac_id_citation reports for the same
    condition, so keeping them here (not shelled to a hook) avoids a duplicate/conflicting message
    for the identical root cause.
    """
    problems: list[str] = []
    by_id = {e.get("id"): e for e in ledger_entries}
    removal_problems, removed_ids = check_removes_ids_validity(plan_steps, ledger_entries)
    problems.extend(removal_problems)
    if run_id is not None:
        problems.extend(check_plan_removal_demand(ledger_entries, removed_ids, run_id))
    for step in plan_steps:
        step_id = step.get("id") or "?"
        ac_ids = step.get("ac_ids") or []
        if not ac_ids:
            if step.get("kind") != "infrastructure":
                problems.append(
                    f"{step_id}: cites no acceptance criteria and is not kind='infrastructure' -- "
                    "every feature step must name the US-####.# ids it fulfils"
                )
            continue
        # Existence+kind validity: shared with check_ac_id_citation (gates/wireframe_linkage_checks.py)
        # via ac_id_existence_kind_problems (2026-09-29, Task 9 fix-review) -- was two independently
        # retyped copies of the identical one-liner/message; only THIS sub-check is shared. The
        # liveness logic below stays here, unchanged -- see this function's own docstring for why.
        existence_problems = ac_id_existence_kind_problems(step_id, ac_ids, by_id)
        if existence_problems:
            problems.extend(existence_problems)
            continue
        liveness_problem = _step_liveness_problem(step_id, ac_ids, by_id)
        if liveness_problem:
            problems.append(liveness_problem)
    # Coverage-side + rework-forbidden: delegated to gates/wireframe_linkage_checks.py (Task 12) --
    # see check_plan_step_coverage_and_rework's own docstring for why it silently (re-)walks
    # plan_steps itself rather than reusing this loop's own `live`/existence computations above.
    problems.extend(check_plan_step_coverage_and_rework(
        plan_steps, ledger_entries, spec_ledger.eligible_ac_ids(ledger_entries, own_ac_ids), prior_steps_by_id,
    ))
    return problems


def _step_liveness_problem(step_id: str, ac_ids: list[str], by_id: dict[Any, dict[str, Any]]) -> str | None:
    """check_plan_linkage's liveness rule for a step whose cited ids all exist as criteria: every one
    of them retired or deferred, or any one of them not live, is a problem; None when all are live."""
    live = [i for i in ac_ids if by_id[i].get("status") in ("active", "revised")]
    if not live:
        return (
            f"{step_id}: every cited criterion ({', '.join(ac_ids)}) is retired or deferred -- "
            "this step implements scope that is out of this ticket; drop it from the plan"
        )
    # A step citing a MIX of live and non-live ids used to slip through here: only the `live`
    # subset was ever inspected below, so a retired/deferred id riding alongside a real one was
    # silently tolerated (found live 2026-08-31, user question: "does the gate strictly
    # enforce that no deleted or deferred AC is fulfilled by any plan item" -- it did not, for
    # exactly this mixed-citation shape). Flag every non-live id individually, not just the
    # all-non-live case above.
    non_live = [i for i in ac_ids if i not in live]
    if non_live:
        return (
            f"{step_id}: cites {', '.join(non_live)}, which {'is' if len(non_live) == 1 else 'are'} "
            "retired or deferred -- ac_ids may only name LIVE criteria; a retired criterion's "
            "delivered artifacts belong in removes_ids instead, and deferred scope must not be "
            "planned at all"
        )
    return None


# DiagramRenderOutcome/_looks_like_infra_failure/_MERMAID_SYNTAX_MARKERS/_mermaid_error_summary all
# moved to gates/diagram_render_checks.py (2026-09-30, Task 12, imported above under their original
# names) so check-diagram-render-stop.mjs -- a NEW same-turn Stop hook that shells out to that
# module's own `render_diagram` -- calls the IDENTICAL classification this gate uses, instead of a
# second, independently-drifting copy of the mmdc-output-reading logic. build_mmdc_argv/
# classify_render_output (also imported above) are the two pieces _render_one below now delegates
# to as well, for the same reason.


_SVG_ROOT = re.compile(r"<svg\b[^>]*>")
_VIEW_BOX_SIZE = re.compile(r'\sviewBox="[-\d.]+[ ,]+[-\d.]+[ ,]+([\d.]+)[ ,]+([\d.]+)"')
_SIZE_ATTR = re.compile(r'\s(?:width|height)="[^"]*"')


def _sized_svg(svg: str) -> str:
    """The SVG with its root sized to its viewBox. mmdc draws `width="100%"` (fit to the page it was drawn on); shown
    as an <img>, that has no size of its own and collapses to nothing in a box that shrinks to fit. Unchanged when the
    root has no viewBox. Pure."""
    root = _SVG_ROOT.search(svg)
    size = _VIEW_BOX_SIZE.search(root.group(0)) if root else None
    if root is None or size is None:
        return svg
    tag = _SIZE_ATTR.sub("", root.group(0))
    tag = f'<svg width="{size.group(1)}" height="{size.group(2)}"{tag[len("<svg"):]}'
    return svg[: root.start()] + tag + svg[root.end():]


async def _render_one(provider: SandboxProvider, thread_id: str, diagram: dict[str, Any]) -> DiagramRenderOutcome:
    """Renders one plan diagram with the image's mmdc: the platform writes the .mmd source, mmdc runs as
    agent:verify from / on absolute paths, and the shared classifier sorts the result into ok, a syntax failure
    or an infra failure. A model-reported name that is not a safe file name is refused before any command is
    built."""
    name = diagram.get("name") or "diagram"
    if not SAFE_DIAGRAM_NAME_RE.match(name):
        # diagram["name"] is model-reported (PlanDiagram.name) -- a real command-injection gap,
        # found by automated security review, if it were interpolated unquoted into the mmdc
        # shell command below without validation first. Rejected as a render failure (not a
        # syntax problem -- the draft node's feedback should ask for a filename-safe name), never
        # silently sanitized/truncated, so the failure is visible rather than papered over.
        return DiagramRenderOutcome(
            name=name,
            ok=False,
            is_infra_failure=False,
            stderr_tail=f"diagram name {name!r} must match {SAFE_DIAGRAM_NAME_RE.pattern} (letters, digits, _, - only)",
        )

    source = diagram.get("mermaid_source") or ""
    # Mermaid has NO backslash escapes -- \" inside a quoted label is always a parse error, and
    # models emit it habitually (observed live: three redraft laps could not shake it). The
    # sequence is never meaningful, so rewriting it to mermaid's own quote entity is lossless.
    source = source.replace('\\"', "#quot;")
    mmd_path = f"{DIAGRAMS_DIR}/{name}.mmd"
    svg_path = f"{DIAGRAMS_DIR}/{name}.svg"

    await repo_files.write_repo_file(provider, thread_id, mmd_path, source)

    # -p points mmdc at a bundled no-sandbox Puppeteer config (see the Dockerfile) -- required to
    # run headless Chromium as a non-root container user without --cap-add=SYS_ADMIN. Paths are
    # shell-quoted even though `name` is now validated above -- DIAGRAMS_DIR is a fixed constant,
    # but quoting is cheap defense-in-depth against a future change to that constant. build_mmdc_argv
    # (gates/diagram_render_checks.py) is the ONE source of truth for this invocation, shared with
    # check-diagram-render-stop.mjs's own render call -- this gate shell-quotes it into a string
    # because provider.exec_in_sandbox runs it through a REMOTE shell, unlike that hook's direct
    # (no-shell) subprocess.run.
    # As agent:verify: a renderer run over a file in the agent's tree (R5), and its SVG lands in the
    # tree as the agent's. Nothing the agent planted may answer for it: the image's root-owned mmdc
    # by absolute path (build_mmdc_argv; `npx` preferred the tree's own node_modules/.bin/mmdc), run
    # from `/` on absolute paths -- puppeteer loads a .puppeteerrc.cjs / puppeteer.config.js found
    # from its cwd upward, which in the tree is agent code inside the renderer (verified live).
    argv = build_mmdc_argv(f"{_TREE}/{mmd_path}", f"{_TREE}/{svg_path}", MERMAID_PUPPETEER_CONFIG_PATH)
    command = "cd / && " + " ".join(shlex.quote(a) for a in argv) + " 2>&1"
    result = await provider.exec_in_sandbox(thread_id, command, runs_as="agent:verify")
    raw_output = result.stdout or result.stderr or ""
    # classify_render_output (gates/diagram_render_checks.py) is the ONE source of truth for
    # infra-vs-syntax classification and stderr_tail trimming -- shared with that same hook's own
    # render call. HEAD as well as tail: mmdc puts the actionable "Parse error on line N ...
    # Expecting ..." at the TOP of its output; a plain tail-only slice would throw that away,
    # leaving only the puppeteer stack this file already documents as useless.
    is_infra, stderr_tail = classify_render_output(result.ok, raw_output)
    if result.ok:
        # The Plan view shows this SVG as an image: drawn here, the browser needs no diagram engine and
        # the page no inline styles. In-place on the draft, like the wireframes' preview_url.
        svg = await repo_files.read_repo_file(provider, thread_id, svg_path)
        diagram.pop("svg", None)
        if svg and len(svg) <= config.PLAN_DIAGRAM_SVG_MAX_CHARS:
            diagram["svg"] = _sized_svg(svg)
    return DiagramRenderOutcome(
        name=name, ok=result.ok, is_infra_failure=is_infra, stderr_tail=stderr_tail
    )


_CHANGE_PRIORITY = ("activated", "new", "modified", "reopened", "deferred", "unchanged")


def _step_change(ac_changes: set[str | None]) -> str | None:
    """A plan step's review badge: the strongest change among the criteria it fulfils, in
    _CHANGE_PRIORITY order ("reopened" -- a bug-reopened criterion -- is real work, ranked just
    under a wording change). None when none of its criteria carries a known change. Pure."""
    return next((c for c in _CHANGE_PRIORITY if c in ac_changes), None)


def _demo() -> None:
    """Runnable check for the pure wireframe validator: `uv run python -m src.gates.diagram_gate`.

    Named `_demo` to match every other gate: graph.assert_gates_have_self_checks() enforces the one
    convention, so a new gate cannot ship without a check that can actually be run.
    """
    from .wireframe_linkage_checks import _demo_wireframe_basics

    # The validators this gate imports from wireframe_linkage_checks: their shared core cases
    # (check_wireframe's accept/reject basics, check_wireframe_has_ac_ids), then this gate's extras.
    _demo_wireframe_basics()
    assert check_wireframe("s", '<div style="background:url(//evil)">x</div>') is not None
    assert check_wireframe("s", "<style>@import url(x)</style><div>x</div>") is not None
    # prose containing "conversion=" must NOT false-positive the on*= handler check
    assert check_wireframe("s", "<div>conversion=42%</div>") is None
    assert check_wireframe("s", "<div>" + "x" * MAX_WIREFRAME_BYTES + "</div>") is not None
    assert check_wireframe("s", "just words, no markup") is not None
    assert check_wireframe("s", '<a href="javascript:alert(1)">x</a>') is not None
    assert check_wireframe("s", '<a href = "JAVASCRIPT:alert(1)">x</a>') is not None
    assert check_wireframe("s", '<iframe srcdoc="<b>x</b>"></iframe>') is not None
    assert check_wireframe("s", '<meta http-equiv="refresh" content="0;url=x"><div>x</div>') is not None
    assert check_wireframe("s", '<object data="x"></object>') is not None
    assert check_wireframe("s", '<form action="/steal"><div>x</div></form>') is not None
    # a plain meta charset/viewport stays legal
    assert check_wireframe("s", '<meta charset="utf-8"><div>x</div>') is None
    # same-document anchors stay legal
    assert check_wireframe("s", '<a href="#section">jump</a><div id="section">x</div>') is None
    # Infra-vs-syntax split (_MERMAID_SYNTAX_MARKERS): a real mmdc parse error must stay a content
    # failure the draft node can act on, while an environment failure must NOT be fed back as
    # "fix your Mermaid" -- that is what burned the plan stage's whole cycle budget live.
    assert _MERMAID_SYNTAX_MARKERS.search("Parse error on line 3: ... Expecting 'SEMI'")
    assert _MERMAID_SYNTAX_MARKERS.search("No diagram type detected matching given configuration")
    assert not _MERMAID_SYNTAX_MARKERS.search(
        'Configuration file "/opt/ai-dev-workflow-plugins/mermaid-puppeteer-config.json" doesn\'t exist'
    )
    assert not _MERMAID_SYNTAX_MARKERS.search("Failed to launch the browser process! spawn ENOENT")
    # check_plan_linkage: one assertion per rule, plus a passing plan.
    ledger = [
        {"id": "US-0001", "kind": "user_story", "status": "active"},
        {"id": "US-0001.1", "kind": "acceptance_criterion", "status": "active"},
        {"id": "US-0001.2", "kind": "acceptance_criterion", "status": "retired"},
        {"id": "US-0001.3", "kind": "acceptance_criterion", "status": "active", "coded_run_id": "r1"},
    ]
    own = {"US-0001.1", "US-0001.2", "US-0001.3"}
    ok_steps = [
        {"id": "PS-1", "description": "build it", "ac_ids": ["US-0001.1"], "kind": "feature"},
        {"id": "PS-2", "description": "wire CI", "ac_ids": [], "kind": "infrastructure"},
    ]
    assert check_plan_linkage(ok_steps, ledger, own, {}) == []
    # feature step with no citations
    assert any("PS-1" in p for p in check_plan_linkage(
        [{"id": "PS-1", "description": "x", "ac_ids": [], "kind": "feature"}], ledger, set(), {}))
    # unknown / non-AC id
    assert any("US-0009.9" in p for p in check_plan_linkage(
        [{"id": "PS-1", "description": "x", "ac_ids": ["US-0009.9"]}], ledger, set(), {}))
    assert any("not an acceptance criterion" in p for p in check_plan_linkage(
        [{"id": "PS-1", "description": "x", "ac_ids": ["US-0001"]}], ledger, set(), {}))
    # every cited AC retired => drop the step
    assert any("retired" in p for p in check_plan_linkage(
        [{"id": "PS-1", "description": "x", "ac_ids": ["US-0001.2"]}], ledger, set(), {}))
    # mixed live + retired citation: the retired id is individually flagged, not silently
    # tolerated because a live id happens to ride along in the same step (the exact gap a live
    # question surfaced 2026-08-31 -- see this block's own comment above).
    assert any("US-0001.2" in p and "US-0001.1" not in p for p in check_plan_linkage(
        [{"id": "PS-1", "description": "x", "ac_ids": ["US-0001.1", "US-0001.2"]}], ledger, set(), {}))
    # new step citing only delivered criteria => rework refused; verbatim carryover exempt
    rework = [{"id": "PS-9", "description": "redo it", "ac_ids": ["US-0001.3"]}]
    assert any("never re-planned" in p for p in check_plan_linkage(rework, ledger, set(), {}))
    assert check_plan_linkage(rework, ledger, set(), {"PS-9": {"id": "PS-9", "description": "redo it"}}) == []
    # coverage direction: undelivered own AC with no step fails; completed AC needs none
    assert any("US-0001.1" in p for p in check_plan_linkage(
        [{"id": "PS-2", "description": "ci", "ac_ids": [], "kind": "infrastructure"}], ledger, own, {}))
    # removal side (2026-08-31): delivered-then-retired demands a removes_ids citation; retired
    # with nothing built demands none; live ids in removes_ids are rejected; a parent story id
    # covers its children.
    removal_ledger = [
        {"id": "US-0004", "kind": "user_story", "status": "retired", "last_revised_run_id": "r2"},
        {"id": "US-0004.1", "kind": "acceptance_criterion", "parent_us_id": "US-0004",
         "status": "retired", "last_revised_run_id": "r2", "coded_run_id": "r1"},  # BUILT, removed
        {"id": "US-0004.2", "kind": "acceptance_criterion", "parent_us_id": "US-0004",
         "status": "retired", "last_revised_run_id": "r2"},  # never built -- greenfield removal
        {"id": "US-0005.1", "kind": "acceptance_criterion", "status": "active"},
    ]
    # No removal step for the delivered criterion => demanded.
    assert any("US-0004.1" in p and "removes_ids" in p for p in check_plan_linkage(
        [{"id": "PS-1", "description": "x", "ac_ids": ["US-0005.1"]}], removal_ledger, set(), {}, run_id="r2"))
    # Naming the AC directly satisfies it; the never-built sibling is never demanded.
    removal_ok = [
        {"id": "PS-1", "description": "build", "ac_ids": ["US-0005.1"]},
        {"id": "PS-2", "description": "remove delete-task UI/API", "ac_ids": [], "kind": "infrastructure",
         "removes_ids": ["US-0004.1"]},
    ]
    assert check_plan_linkage(removal_ok, removal_ledger, set(), {}, run_id="r2") == []
    # Parent story id covers its delivered child.
    removal_ok[1]["removes_ids"] = ["US-0004"]
    assert check_plan_linkage(removal_ok, removal_ledger, set(), {}, run_id="r2") == []
    # A live id in removes_ids is rejected.
    assert any("NOT retired" in p for p in check_plan_linkage(
        [{"id": "PS-2", "description": "x", "ac_ids": [], "kind": "infrastructure",
          "removes_ids": ["US-0005.1"]}], removal_ledger, set(), {}, run_id="r2"))
    # Retired in an EARLIER run (not this one) demands nothing new.
    assert check_plan_linkage(
        [{"id": "PS-1", "description": "build", "ac_ids": ["US-0005.1"]}],
        removal_ledger, set(), {}, run_id="r3") == []
    # plan.md preview link: html-preview.github.io over the branch's blob URL, exact shape.
    assert wireframe_preview_url("acme", "shop", "ai-dev-workflow/abc", "catalog") == (
        "https://html-preview.github.io/?url=https://github.com/acme/shop/blob/ai-dev-workflow/abc/"
        ".ai-dev-workflow/plan/wireframes/catalog.html"
    )
    from ..markdown_render import render_plan_markdown

    # check_wireframe_ac_ids (user requirement 2026-08-31): citation-validity only, no coverage
    # demand -- a real AC id passes, an invented/mistyped one is rejected.
    assert check_wireframe_ac_ids(
        [{"screen": "task-list", "ac_ids": ["US-0001.1"]}], ledger,
    ) == []
    assert any("bogus" in p for p in check_wireframe_ac_ids(
        [{"screen": "task-list", "ac_ids": ["bogus"]}], ledger,
    ))
    assert any("US-0001" in p for p in check_wireframe_ac_ids(
        [{"screen": "task-list", "ac_ids": ["US-0001"]}], ledger,  # a story id, not a criterion
    ))

    _demo_check_wireframe_ac_ids(render_plan_markdown)


def _demo_check_wireframe_ac_ids(render_plan_markdown) -> None:
    """Self-check, continued from _demo: the wireframe/plan-step AC coverage checks."""
    # check_wireframe_has_ac_ids -- the mirror direction check_wireframe_ac_ids never covered: a
    # wireframe that cites NOTHING is rejected (it would dodge e2e's wireframe-coverage gate
    # entirely, having nothing to match against), one that cites something real passes -- is in
    # _demo's shared wireframe_linkage_checks cases above.

    # check_ui_wireframe_coverage (user requirement 2026-09-01): a ui_related AC with no
    # wireframe citing it is flagged; one covered by ANY wireframe's ac_ids passes.
    assert check_ui_wireframe_coverage({"US-0001.1"}, []) and "US-0001.1" in check_ui_wireframe_coverage({"US-0001.1"}, [])[0]
    assert check_ui_wireframe_coverage({"US-0001.1"}, [{"screen": "task-list", "ac_ids": ["US-0001.1"]}]) == []
    assert check_ui_wireframe_coverage(set(), [{"screen": "task-list", "ac_ids": []}]) == []

    # wireframes is WireframePresence-shaped (schemas.py, Task 10), not a bare list.
    rendered = render_plan_markdown({"wireframes": {"status": "present", "values": [
        {"screen": "catalog", "html_source": "<html></html>", "preview_url": "https://html-preview.github.io/?url=x"},
        {"screen": "cart", "html_source": "<html></html>"},
    ]}})
    assert "- [catalog](plan/wireframes/catalog.html) -- [preview](https://html-preview.github.io/?url=x)" in rendered, rendered
    assert "- [cart](plan/wireframes/cart.html)\n" in rendered, rendered

    # _presence_values: the DiagramPresence/WireframePresence -> plain-list extraction this gate
    # relies on throughout verify_plan_diagrams. Now schemas.presence_values under this module's
    # own alias (final review fix wave consolidated 6 near-identical private copies into one) --
    # this module's own former version used `list(entry or [])` for the non-dict fallback rather
    # than an isinstance check; confirmed here that the shared isinstance-checked version still
    # returns the identical [] for both None and a missing field, the only two shapes this gate's
    # real callers (a freshly-produced ImplementationPlan dump) ever hand it.
    assert _presence_values({"status": "present", "values": [{"screen": "x"}], "reason": ""}) == [{"screen": "x"}]
    assert _presence_values({"status": "absent", "values": [], "reason": "no UI work"}) == []
    assert _presence_values(None) == []

    # Task 13b: PLAN_HARD_RULES -- one line per real rejection branch in verify_plan_diagrams
    # (see the constant's own comment for the count breakdown).
    assert len(PLAN_HARD_RULES) == 21, len(PLAN_HARD_RULES)
    assert all(isinstance(r, str) and r.strip() for r in PLAN_HARD_RULES)

    # --- File-based-editing plan, Part 2 sect. 6: check_dangling_visual_retirement ---
    retirement_ledger = [
        {"id": "US-0006.1", "kind": "acceptance_criterion", "status": "retired"},
        {"id": "US-0006.2", "kind": "acceptance_criterion", "status": "active"},
    ]
    # A wireframe citing ONLY retired criteria and not named retired -- flagged.
    assert any(
        "task-list" in p
        for p in check_dangling_visual_retirement(
            [{"screen": "task-list", "ac_ids": ["US-0006.1"]}], [], retirement_ledger, set(), set()
        )
    )
    # Same, but already named in retired_wireframe_screens -- not flagged.
    assert check_dangling_visual_retirement(
        [{"screen": "task-list", "ac_ids": ["US-0006.1"]}], [], retirement_ledger, {"task-list"}, set()
    ) == []
    # A live citation alongside a retired one is fine -- not flagged.
    assert check_dangling_visual_retirement(
        [{"screen": "task-list", "ac_ids": ["US-0006.1", "US-0006.2"]}], [], retirement_ledger, set(), set()
    ) == []
    # user_flow diagrams get the identical treatment; er/architecture never do (whole-system views).
    assert any(
        "old-flow" in p
        for p in check_dangling_visual_retirement(
            [], [{"name": "old-flow", "kind": "user_flow", "ac_ids": ["US-0006.1"]}], retirement_ledger, set(), set()
        )
    )
    assert check_dangling_visual_retirement(
        [], [{"name": "system-er", "kind": "er", "ac_ids": []}], retirement_ledger, set(), set()
    ) == [], "er/architecture diagrams are never retired this way"

    # --- check_stale_visual_review ---
    changed_ledger = [
        {"id": "US-0007.1", "kind": "acceptance_criterion", "status": "revised", "last_revised_run_id": "r9", "first_seen_run_id": "r1"},
        {"id": "US-0007.2", "kind": "acceptance_criterion", "status": "active", "first_seen_run_id": "r1", "last_revised_run_id": "r1"},
    ]
    # er/architecture blanket trigger: spec changed this run, diagram not in diagrams_reviewed -> flagged.
    assert any(
        "system-er" in p
        for p in check_stale_visual_review(
            [{"name": "system-er", "kind": "er", "ac_ids": []}], [], {"system-er"}, set(),
            changed_ledger, "r9", set(), [], [],
        )
    )
    # ...but a brand-new one (no prior approved plan has it, e.g. a ticket's first plan) is exempt.
    assert check_stale_visual_review(
        [{"name": "fresh-er", "kind": "er", "ac_ids": []}], [], set(), set(),
        changed_ledger, "r9", set(), [], [],
    ) == [], "an er diagram created THIS run can't be stale"
    # Confirmed current satisfies it.
    assert check_stale_visual_review(
        [{"name": "system-er", "kind": "er", "ac_ids": []}], [], {"system-er"}, set(),
        changed_ledger, "r9", set(),
        [{"name": "system-er", "action": "confirmed_current", "reason": "still accurate"}], [],
    ) == []
    # user_flow/wireframe per-item trigger: only a PRE-EXISTING item whose own cited AC changed is
    # demanded -- a brand-new one (not in the prior set) is exempt, and an untouched AC's item is
    # never demanded even though the spec changed elsewhere this run.
    assert check_stale_visual_review(
        [{"name": "brand-new-flow", "kind": "user_flow", "ac_ids": ["US-0007.1"]}], [], set(), set(),
        changed_ledger, "r9", set(), [], [],
    ) == [], "a diagram created THIS run is exempt -- its existence already proves it isn't stale"
    assert check_stale_visual_review(
        [], [{"screen": "untouched", "ac_ids": ["US-0007.2"]}], set(), {"untouched"},
        changed_ledger, "r9", set(), [], [],
    ) == [], "a wireframe whose own cited AC did not change this run is never demanded"
    assert any(
        "affected-flow" in p
        for p in check_stale_visual_review(
            [{"name": "affected-flow", "kind": "user_flow", "ac_ids": ["US-0007.1"]}], [], {"affected-flow"}, set(),
            changed_ledger, "r9", set(), [], [],
        )
    )
    # A bug-reopened (wording unchanged) AC also triggers the per-item wireframe/user_flow check.
    assert any(
        "reopened-screen" in p
        for p in check_stale_visual_review(
            [], [{"screen": "reopened-screen", "ac_ids": ["US-0007.2"]}], set(), {"reopened-screen"},
            changed_ledger, "r9", {"US-0007.2"}, [], [],
        )
    )

    # A step inherits the strongest change of the criteria it fulfils. A bug-reopened criterion
    # ("reopened", spec_ledger.gate_change_status) is real work -- a step citing only reopened
    # criteria must not lose its badge and read as untouched.
    assert _step_change({"reopened", "unchanged"}) == "reopened"
    assert _step_change({"modified", "reopened"}) == "modified"
    assert _step_change({"new", "activated"}) == "activated"
    assert _step_change({"unchanged"}) == "unchanged"
    assert _step_change({None}) is None

    # _render_one: the platform writes the source (tree-write), mmdc renders it as agent:verify --
    # a renderer over a file in the agent's tree (Auth Phase 3a, R5). Final review, Minor 4: the
    # image's mmdc by absolute path (npx preferred an agent-plantable node_modules/.bin/mmdc), from
    # `/` on absolute paths (puppeteer loads a config file found from its cwd upward).
    import asyncio as _aio
    from types import SimpleNamespace as _NS
    from unittest.mock import patch

    from ..sandbox.provider import sandbox_command

    class _RenderRec:
        """Fake provider that classifies and records every render command with its user, and always succeeds."""
        def __init__(self) -> None:
            """Starts with no recorded calls."""
            self.calls: list[tuple[str, Any]] = []

        async def exec_in_sandbox(self, _t: str, command: str, **kw: Any) -> Any:
            """Classifies the command past the platform refusals, records it (whole for agent:verify, else its
            first word) with its user, and succeeds."""
            sandbox_command(command, runs_as=kw.get("runs_as"))  # past R2's refusals
            self.calls.append((command if kw.get("runs_as") == "agent:verify" else command.split()[0], kw.get("runs_as")))
            return _NS(ok=True, returncode=0, stdout="<svg>arch</svg>" if command.startswith("cat ") else "", stderr="")

    rec = _RenderRec()
    arch = {"name": "arch", "mermaid_source": "erDiagram\n  A ||--o{ B : has", "svg": "<svg>stale</svg>"}
    outcome = _aio.run(_render_one(rec, "t", arch))  # type: ignore[arg-type]
    assert outcome.ok and rec.calls == [
        ("/opt/aidw/bin/tree-write", "platform"),
        ("cd / && /usr/bin/mmdc -i /workspace/repo/.ai-dev-workflow/plan/diagrams/arch.mmd "
         "-o /workspace/repo/.ai-dev-workflow/plan/diagrams/arch.svg "
         "-p /opt/ai-dev-workflow-plugins/mermaid-puppeteer-config.json 2>&1", "agent:verify"),
        ("cat .ai-dev-workflow/plan/diagrams/arch.svg", "agent:verify"),
    ], rec.calls
    # The drawn SVG replaces the last lap's on the draft; one over the size cap stays out of it.
    assert arch["svg"] == "<svg>arch</svg>", arch
    # Sized from the viewBox: as an <img>, mmdc's width="100%" would collapse to nothing.
    mmdc_root = '<svg id="my-svg" width="100%" xmlns="http://www.w3.org/2000/svg" style="max-width: 776.281px;" viewBox="0 0 776.28125 188.9">'
    assert _sized_svg(mmdc_root + "<g/></svg>") == (
        '<svg width="776.28125" height="188.9" id="my-svg" xmlns="http://www.w3.org/2000/svg" style="max-width: 776.281px;" '
        'viewBox="0 0 776.28125 188.9"><g/></svg>'
    ), _sized_svg(mmdc_root)
    assert _sized_svg('<svg width="100%"><rect width="5"/></svg>') == '<svg width="100%"><rect width="5"/></svg>'
    with patch.object(config, "PLAN_DIAGRAM_SVG_MAX_CHARS", 3):
        _aio.run(_render_one(_RenderRec(), "t", arch))  # type: ignore[arg-type]
    assert "svg" not in arch, arch

    _demo_verify_checks()
    print("diagram_gate wireframe self-check: all assertions passed")


def _demo_verify_checks() -> None:
    """Per-sub-check rows from verify_plan_diagrams, end to end against an in-memory sandbox."""
    import asyncio
    import re
    from pathlib import Path
    from types import SimpleNamespace
    from unittest.mock import patch

    from .. import session_store

    # Every declared check is recorded somewhere in this module.
    src = Path(__file__).read_text(encoding="utf-8")
    for name, value in list(globals().items()):
        if isinstance(value, Check) and value in VERIFY_CHECKS:
            assert re.search(rf"log\.(passed|failed|infra|skipped|advisory)\({name}\b", src), name
    assert len({c.id for c in VERIFY_CHECKS}) == len(VERIFY_CHECKS)

    files: dict[str, str] = {}
    scope_ok = [True]
    render_result = [DiagramRenderOutcome(name="arch", ok=True, is_infra_failure=False, stderr_tail="")]

    async def _read(_p, _t, path):
        """Stub for repo_files.read_repo_file over the in-memory files."""
        return files.get(path)

    async def _write(_p, _t, path, content):
        """Stub for repo_files.write_repo_file into the in-memory files."""
        files[path] = content

    ledger_rows: list[dict[str, Any]] = []

    async def _ledger(*_a):
        """Stub for spec_ledger.load_ledger returning copies of the fixture rows."""
        return [dict(r) for r in ledger_rows]

    async def _noop(*_a, **_k):
        """Stub that does nothing: stands in for the ledger save and the session lookup."""
        return None

    async def _scope(*_a, **_k):
        """Stub for the write-scope check: counts its calls and passes or fails as scope_ok says."""
        _scope.calls += 1  # type: ignore[attr-defined]
        bad = [] if scope_ok[0] else ["src/app.py"]
        return write_scope_gate.WriteScopeOutcome(passed=scope_ok[0], violating_paths=bad, changed_paths=bad)

    async def _commit(*_a, **_k):
        """Stub for git_ops.commit_paths that only counts its calls."""
        _commit.calls += 1  # type: ignore[attr-defined]

    _scope.calls = _commit.calls = 0  # type: ignore[attr-defined]  # read by _demo_access_rules (A45)

    async def _render(_p, _t, diagram):
        """Stub for _render_one returning the canned render outcome."""
        return render_result[0]

    class _Sandbox:
        """Fake sandbox that lists the draft wireframe and diagram files from the in-memory files."""
        async def exec_in_sandbox(self, _t, cmd, **_kw):
            """Lists the .html or .mmd names in the draft folder the command names; asserts agent:verify."""
            assert _kw.get("runs_as") == "agent:verify", (cmd, _kw)  # listing the agent's draft dirs (R5)
            ext = ".html" if DRAFT_WIREFRAMES_DIR in cmd else ".mmd"
            folder = DRAFT_WIREFRAMES_DIR if ext == ".html" else DRAFT_DIAGRAMS_DIR
            names = [p.rsplit("/", 1)[1] for p in files if p.startswith(folder + "/") and p.endswith(ext)]
            return SimpleNamespace(stdout="\n".join(names), stderr="", ok=True)

    def _reset(manifest: dict[str, Any]) -> None:
        """Resets the in-memory files to one infrastructure step and the given manifest's diagram and wireframe
        sources."""
        files.clear()
        files[DRAFT_STEPS_PATH] = json.dumps({"plan_steps": [
            {"id": "PS-1", "description": "wire CI", "ac_ids": [], "kind": "infrastructure"}
        ], "retired_step_ids": []})
        files[DRAFT_MANIFEST_PATH] = json.dumps(manifest)
        for d in manifest.get("diagrams", []):
            files[f"{DRAFT_DIAGRAMS_DIR}/{d['name']}.mmd"] = "erDiagram\n  A ||--o{ B : has"
        for wf in manifest.get("wireframes", []):
            files[f"{DRAFT_WIREFRAMES_DIR}/{wf['screen']}.html"] = "<div><script>x()</script></div>"
        scope_ok[0] = True

    one_diagram = {"wireframes": [], "diagrams": [{"name": "arch", "kind": "er", "ac_ids": []}]}

    def _run(factory_args: tuple, content: dict[str, Any], chat_provider: str = "copilot", ran: bool = True,
             state: dict[str, Any] | None = None):
        """Runs a verify built by make_verify_plan_diagrams over the in-memory sandbox and returns the result
        and its check rows."""
        verify = make_verify_plan_diagrams(*factory_args)
        log = CheckLog("plan_verify", VERIFY_CHECKS, strict=True)
        result = asyncio.run(verify("t", content, "r1", None, _Sandbox(), chat_provider, 0, ran, log=log, state=state))  # type: ignore[arg-type]
        return result, [(r["id"], r["status"]) for r in result.checks]

    def _s_passing_and_audit_skips() -> None:
        """Self-check: the passing path, with audit and wireframe checks skipped for their stated reasons."""
        # Passing path, brownfield-plan (no audit role): everything passed or skipped, audit skipped
        # for the stated reason, wireframe checks skipped (none in this plan).
        _reset(one_diagram)
        result, rows = _run(("brownfield-plan", False), {"x": 1})
        assert result.passed, result.feedback
        assert rows == [
            ("plan.content_nonempty", "passed"), ("plan.write_scope", "passed"),
            *((c.id, "skipped") for c in _ACCESS_CHECKS), ("plan.steps_json", "passed"),
            ("plan.audit_full_read", "skipped"), ("plan.ledger_sync", "passed"), ("plan.manifest_json", "passed"),
            ("plan.visual_retirement", "passed"), ("plan.visual_review_current", "skipped"),
            ("plan.visual_files_readable", "passed"), ("plan.revised_claims", "passed"),
            ("plan.step_linkage", "passed"), ("plan.scaffold_provided", "skipped"), ("plan.wireframe_ac_ids", "skipped"),
            ("plan.wireframe_has_ac_ids", "skipped"), ("plan.ui_wireframe_coverage", "passed"),
            ("plan.step_wireframe_coverage", "passed"), ("plan.wireframe_html", "skipped"),
            ("plan.wireframe_testids", "skipped"), ("plan.mermaid_render", "passed"),
        ], rows
        assert [r.id for r in VERIFY_CHECKS] == [i for i, _ in rows]
        assert result.checks[9]["detail"] == "no audit role for this stage", result.checks[9]
        # No audit, no diagrams_reviewed to read: the visual-review row is skipped, same reason.
        assert result.checks[13]["detail"] == "no audit role for this stage", result.checks[13]
        assert all(r["detail"] == "access rules are planned at the plan stage only" for r in result.checks[2:8])
        # Plan stage whose mode skipped the audit this lap: a different skip reason.
        _reset(one_diagram)
        result, _ = _run(("plan",), {"x": 1}, ran=False)
        assert result.passed and result.checks[9]["detail"] == "audit did not run this lap", result.checks[9]
        assert result.checks[13] == {**result.checks[13], "status": "skipped", "detail": "audit did not run this lap"}

    def _s_precheck_injects() -> None:
        """Self-check: a pre-check failure still injects the resolved plan into the draft, so an advisory
        failure reaches the human gate with steps and diagrams."""
        # A pre-check failure still injects the resolved plan into the draft: an advisory (yolo)
        # failure goes straight to the human gate, which must render steps/diagrams, not nothing.
        _reset(one_diagram)
        files[workflow_persistence.PLAN_APPROVED_PATH] = json.dumps({"diagrams": {"status": "present", "values": [
            {"name": "arch", "mermaid_source": files[f"{DRAFT_DIAGRAMS_DIR}/arch.mmd"]}
        ]}})
        draft: dict[str, Any] = {"x": 1, "diagrams_reviewed": [{"name": "arch", "action": "revised", "reason": "r"}]}
        result, rows = _run(("plan",), draft)
        assert not result.passed and rows[-1] == ("plan.revised_claims", "failed"), rows
        assert [s["id"] for s in draft["plan_steps"]] == ["PS-1"], draft
        assert draft["plan_steps"][0]["changed_this_ticket"] is True, "stamped before the pre-check return"
        assert draft["diagrams"]["values"][0]["name"] == "arch", draft

    def _s_scaffold_provided() -> None:
        """Self-check of scaffold_provided_criteria in steps.json: a live criterion passes and lands in the
        draft, an unknown id fails naming it, an entry with no reason fails the shape check."""
        # scaffold_provided_criteria (steps.json): a live criterion passes and lands in the draft
        # (so the approved plan carries it to the red gate); an unknown id fails verify, naming it;
        # an entry with no reason fails the steps.json shape check.
        ledger_rows[:] = [{"id": "US-0001.1", "kind": "acceptance_criterion", "status": "active"}]
        for ac_id, expected in (("US-0001.1", "passed"), ("US-0009.9", "failed")):
            _reset(one_diagram)
            files[DRAFT_STEPS_PATH] = json.dumps({
                **json.loads(files[DRAFT_STEPS_PATH]),
                "scaffold_provided_criteria": [{"ac_id": ac_id, "reason": "the stack's scaffold wires sign-in"}],
            })
            draft = {"x": 1}
            result, rows = _run(("brownfield-plan", False), draft)
            assert dict(rows)["plan.scaffold_provided"] == expected, rows
            assert result.passed is (expected == "passed"), result.feedback
            assert draft["scaffold_provided_criteria"] == [{"ac_id": ac_id, "reason": "the stack's scaffold wires sign-in"}]
            assert "scaffold_provided_criteria" in json.loads(files[DRAFT_STEPS_PATH]), "the write-back keeps the list"
        assert "scaffold_provided_criteria: cites US-0009.9" in result.feedback, result.feedback
        _reset(one_diagram)
        files[DRAFT_STEPS_PATH] = json.dumps({"plan_steps": [], "scaffold_provided_criteria": [{"ac_id": "US-0001.1"}]})
        result, rows = _run(("brownfield-plan", False), {"x": 1})
        assert ("plan.steps_json", "failed") in rows and "scaffold_provided_criteria" in result.feedback, rows

        def _with_provided(*ac_ids: str) -> None:
            """Resets the draft and marks the given criteria as scaffold-provided in steps.json."""
            _reset(one_diagram)
            files[DRAFT_STEPS_PATH] = json.dumps({
                **json.loads(files[DRAFT_STEPS_PATH]),
                "scaffold_provided_criteria": [{"ac_id": a, "reason": "r"} for a in ac_ids],
            })

        # A duplicate entry is a steps.json shape problem.
        _with_provided("US-0001.1", "US-0001.1")
        result, rows = _run(("brownfield-plan", False), {"x": 1})
        assert ("plan.steps_json", "failed") in rows and "more than once" in result.feedback, rows
        # A retired criterion: the advice is to drop it from the list, not removes_ids.
        ledger_rows.append({"id": "US-0001.9", "kind": "acceptance_criterion", "status": "retired"})
        _with_provided("US-0001.9")
        result, rows = _run(("brownfield-plan", False), {"x": 1})
        assert dict(rows)["plan.scaffold_provided"] == "failed", rows
        assert "remove it from scaffold_provided_criteria" in result.feedback and "removes_ids" not in result.feedback, result.feedback
        # Listing every criterion this ticket still owes leaves the red gate nothing that must fail.
        ledger_rows.append({"id": "US-0001.2", "kind": "acceptance_criterion", "status": "active"})
        spec = {"user_stories": [{"id": "US-0001", "acceptance_criteria": [{"id": "US-0001.1"}, {"id": "US-0001.2"}]}]}
        for listed, expected in ((("US-0001.1", "US-0001.2"), "failed"), (("US-0001.1",), "passed")):
            _with_provided(*listed)
            files[workflow_persistence.SPECIFICATION_APPROVED_PATH] = json.dumps(spec)
            result, rows = _run(("brownfield-plan", False), {"x": 1})
            assert dict(rows)["plan.scaffold_provided"] == expected, (listed, rows)
        _with_provided("US-0001.1", "US-0001.2")
        files[workflow_persistence.SPECIFICATION_APPROVED_PATH] = json.dumps(spec)
        result, _ = _run(("brownfield-plan", False), {"x": 1})
        assert "at least one criterion must need feature code, or the pre-coding red gate can never pass" in result.feedback
        ledger_rows.clear()

    def _s_plan_step_tests() -> None:
        """Self-check: PlanStep.tests survives the ledger round trip into the draft and the written-back
        steps.json, and a malformed entry is a shape failure."""
        # PlanStep.tests survives the ledger round trip: the draft (the approved plan's content) and
        # the written-back steps.json (the next ticket's seed) carry them, [] on a step with none. A
        # malformed entry is a steps.json shape failure, never a crash.
        _reset(one_diagram)
        share_test = {"file": "tests/e2e/share.spec.ts", "covers": "unknown-id share link shows no date"}
        steps_doc = json.loads(files[DRAFT_STEPS_PATH])
        steps_doc["plan_steps"].append(
            {"id": "PS-2", "description": "share", "ac_ids": [], "kind": "infrastructure", "tests": [share_test]}
        )
        files[DRAFT_STEPS_PATH] = json.dumps(steps_doc)
        draft: dict[str, Any] = {"x": 1}
        result, _ = _run(("brownfield-plan", False), draft)
        assert result.passed, result.feedback
        assert [s["tests"] for s in draft["plan_steps"]] == [[], [share_test]], draft["plan_steps"]
        assert [s["tests"] for s in json.loads(files[DRAFT_STEPS_PATH])["plan_steps"]] == [[], [share_test]]
        _reset(one_diagram)
        steps_doc["plan_steps"][1]["tests"] = [{"file": "tests/e2e/share.spec.ts"}]
        files[DRAFT_STEPS_PATH] = json.dumps(steps_doc)
        result, rows = _run(("brownfield-plan", False), {"x": 1})
        assert ("plan.steps_json", "failed") in rows and "plan_steps[1]" in result.feedback, rows
        assert "covers" in result.feedback, result.feedback

    def _s_changed_this_ticket() -> None:
        """Self-check: changed_this_ticket flags new and really revised steps only, and the steps.json
        write-back never carries the flag."""
        # changed_this_ticket (run "r1"): a new step and a really revised one are flagged; a step from
        # an earlier run, re-cited unchanged or not cited at all, is not. The steps.json write-back
        # (the next ticket's seed) never carries the flag.
        def _prior(step_id: str, description: str) -> dict[str, Any]:
            """A ledger row for a plan step first seen and last revised in an earlier run."""
            return {"id": step_id, "kind": "plan_step", "status": "active", "description": description, "ac_ids": [],
                    "step_kind": "infrastructure", "removes_ids": [], "first_seen_run_id": "r0", "last_revised_run_id": "r0"}

        ledger_rows[:] = [_prior("PS-1", "wire CI"), _prior("PS-2", "old share"), _prior("PS-4", "carried, not cited")]
        _reset(one_diagram)
        steps_doc = json.loads(files[DRAFT_STEPS_PATH])
        steps_doc["plan_steps"] += [
            {"id": "PS-2", "description": "share", "ac_ids": [], "kind": "infrastructure"},
            {"id": "PS-3", "description": "new", "ac_ids": [], "kind": "infrastructure"},
        ]
        files[DRAFT_STEPS_PATH] = json.dumps(steps_doc)
        draft: dict[str, Any] = {"x": 1}
        result, _ = _run(("brownfield-plan", False), draft)
        assert result.passed, result.feedback
        flags ={s["id"]: s["changed_this_ticket"] for s in draft["plan_steps"]}
        assert flags == {"PS-1": False, "PS-2": True, "PS-4": False, "PS-3": True}, flags
        assert all("changed_this_ticket" not in s for s in json.loads(files[DRAFT_STEPS_PATH])["plan_steps"])
        ledger_rows.clear()

    def _s_wireframe_testids() -> None:
        """Self-check of plan.wireframe_testids: a wireframe citing a criterion first seen this run must name
        its elements; earlier-run and baseline criteria never ask."""
        # plan.wireframe_testids: a wireframe citing a criterion first seen this run ("r1") must name
        # its elements; one citing only an earlier run's criterion, or the baseline pass, never asks. A
        # brownfield first ticket's baseline criterion (first seen this run, already coded) is not
        # touched -- unless the ticket reopens it as a bug.
        notes = {"wireframes": [{"screen": "notes", "ac_ids": ["US-0001.1"]}], "diagrams": one_diagram["diagrams"]}
        for seen, coded, bug, factory, html, expected in (
            ("r1", None, False, ("plan",), "<div>Notes</div>", "failed"),
            ("r1", None, False, ("plan",), '<div data-testid="note-list">Notes</div>', "passed"),
            ("r0", None, False, ("plan",), "<div>Notes</div>", "skipped"),
            ("r1", None, False, ("brownfield-plan", False), "<div>Notes</div>", "skipped"),
            ("r1", "r1", False, ("plan",), "<div>Notes</div>", "skipped"),
            ("r1", "r1", True, ("plan",), "<div>Notes</div>", "failed"),
        ):
            ledger_rows[:] = [{"id": "US-0001.1", "kind": "acceptance_criterion", "status": "active",
                               "first_seen_run_id": seen, "coded_run_id": coded}]
            _reset(notes)
            files[f"{DRAFT_WIREFRAMES_DIR}/notes.html"] = html
            if bug:
                files[workflow_persistence.SPECIFICATION_APPROVED_PATH] = json.dumps({"bug_affected_ac_ids": ["US-0001.1"]})
            with patch.object(session_store, "get_session", _noop):  # the preview-link lookup: no DB here
                result, rows = _run(factory, {"x": 1}, ran=False)
            assert dict(rows)["plan.wireframe_testids"] == expected, (seen, coded, bug, factory, rows)
            assert result.passed is (expected != "failed"), result.feedback
            if expected == "failed":
                assert "wireframe 'notes' cites a criterion this ticket touches but declares no data-testid" in result.feedback
                assert result.report["wireframe_testids_failed"], result.report
        ledger_rows.clear()

    def _s_early_returns() -> None:
        """Self-check: early returns record the failing check and nothing after it."""
        # Early returns record the failing id and nothing after it. The write-scope failure returns
        # after the access block (A45): with no state its six rows are skipped.
        _, rows = _run(("plan",), {})
        assert rows == [("plan.content_nonempty", "failed")], rows
        _reset(one_diagram)
        scope_ok[0] = False
        _, rows = _run(("plan",), {"x": 1})
        assert rows == [("plan.content_nonempty", "passed"), ("plan.write_scope", "failed"),
                        *((c.id, "skipped") for c in _ACCESS_CHECKS)], rows
        _reset(one_diagram)
        result, rows = _run(("plan",), {"x": 1}, chat_provider="claude")  # no audit session to read
        assert result.report["infra_error"] == "audit_transcript_unreadable", result.report
        assert rows[-1] == ("plan.audit_full_read", "infra") and len(rows) == 10, rows

    def _s_collected_failures() -> None:
        """Self-check: collected failures (steps.json and manifest.json both missing) fail together in one lap."""
        # Collected: steps.json and manifest.json both missing -> both failed in one lap.
        files.clear()
        result, rows = _run(("plan",), {"x": 1})
        assert rows[8:] == [("plan.steps_json", "failed"), ("plan.manifest_json", "failed")], rows
        assert not result.passed and result.checks[8]["detail"].startswith(DRAFT_STEPS_PATH)

        # Collected structural failures: an uncited, script-bearing wireframe and a syntax-broken
        # diagram all report in the same lap.
        _reset({"wireframes": [{"screen": "home", "ac_ids": []}], "diagrams": one_diagram["diagrams"]})
        render_result[0] = DiagramRenderOutcome(name="arch", ok=False, is_infra_failure=False, stderr_tail="Parse error on line 2")
        result, rows = _run(("plan",), {"x": 1})
        failed = {i for i, s in rows if s == "failed"}
        assert failed == {"plan.wireframe_has_ac_ids", "plan.wireframe_html", "plan.mermaid_render"}, rows
        assert not result.passed and "infra_failure" in result.report
        # Broken renderer: infra row, not a content failure.
        _reset(one_diagram)
        render_result[0] = DiagramRenderOutcome(name="arch", ok=False, is_infra_failure=True, stderr_tail="spawn ENOENT")
        result, rows = _run(("plan",), {"x": 1})
        assert rows[-1] == ("plan.mermaid_render", "infra") and result.report["infra_failure"] is True, rows

    real = (repo_files.read_repo_file, repo_files.write_repo_file, spec_ledger.load_ledger,
            spec_ledger.save_ledger, git_ops.commit_paths, write_scope_gate.check_write_scope,
            chat_model.get_session_id, globals()["_render_one"])
    (repo_files.read_repo_file, repo_files.write_repo_file, spec_ledger.load_ledger, spec_ledger.save_ledger,
     git_ops.commit_paths, write_scope_gate.check_write_scope) = (_read, _write, _ledger, _noop, _commit, _scope)
    chat_model.get_session_id = lambda *_a, **_k: None
    globals()["_render_one"] = _render
    try:
        _s_passing_and_audit_skips()
        _s_precheck_injects()
        _s_scaffold_provided()
        _s_plan_step_tests()
        _s_changed_this_ticket()
        _s_wireframe_testids()
        _demo_access_rules(_reset, _run, files, one_diagram)
        _s_early_returns()
        _s_collected_failures()
    finally:
        (repo_files.read_repo_file, repo_files.write_repo_file, spec_ledger.load_ledger, spec_ledger.save_ledger,
         git_ops.commit_paths, write_scope_gate.check_write_scope, chat_model.get_session_id) = real[:7]
        globals()["_render_one"] = real[7]


def _demo_access_rules(
    _reset: Callable[[dict[str, Any]], None], _run: Callable[..., Any], files: dict[str, str], one_diagram: dict[str, Any],
) -> None:
    """Task 5's access block inside verify_plan_diagrams, on _demo_verify_checks' in-memory sandbox,
    with the DB baseline (access_matrix.baseline) and the session row patched."""
    import copy
    from unittest.mock import patch

    k_admin, k_reports, k_billing, k_r = (["ui", "GET", "/admin"], ["ui", "GET", "/reports"], ["ui", "GET", "/billing"],
                                          ["ui", "*", "/r"])

    def ar(n: int, route: str, access: str, roles: tuple = (), stories: tuple = ("US-0002",), method: str = "GET",
           scoped: bool = False) -> dict[str, Any]:
        """An approved access rule fixture for a route, access level, roles and stories."""
        return {"id": f"AR-{n}", "origin": "ui", "method": method, "route": route, "access": access, "roles": list(roles),
                "resource_scoped": scoped, "story_ids": list(stories), "level": "approved"}

    def row(n: int, branch: str, base: list[int], rules: list[dict[str, Any]], changed: list = (), retired: list = (),
            acked: list = ()) -> dict[str, Any]:
        """An access-matrix row fixture: its branch, base rows, rules and change keys."""
        return {"row_id": n, "work_branch": branch, "base_row_ids": base, "rules": rules, "changed_keys": list(changed),
                "retired_keys": list(retired), "acked_keys": list(acked)}

    admin = ar(1, "/admin", "roles", ("Admin",))
    row7 = row(7, "ai-dev-workflow/s1", [], [admin], [k_admin])
    b7 = {"row_ids": [7], "newest_row_id": 7, "verified_sha": "abc123", "rules": [admin], "change_sets": [row7],
          "own_change_sets": []}
    row9 = row(9, "ai-dev-workflow/t", [7], [admin, ar(2, "/reports", "roles", ("Admin",))], [k_reports])
    session = {"owner": "acme", "repo": "notes", "source_branch": "main", "work_branch": "ai-dev-workflow/t"}
    stories = [
        {"id": "US-0001", "title": "Browse products", "access": "anonymous", "roles": []},
        {"id": "US-0002", "title": "Admin dashboard", "access": "roles", "roles": ["Admin"]},
        {"id": "US-0003", "title": "Notes"},  # legacy: no access tag
    ]
    good = {"rules": [
        {"origin": "ui", "method": "GET", "route": "/products/[id]", "access": "anonymous", "story_ids": ["US-0001"]},
        {"origin": "ui", "method": "get", "route": "/admin/", "access": "roles", "roles": ["Admin"], "story_ids": ["US-0002"]},
    ]}
    bad = {"rules": [
        {"origin": "ui", "method": "GET", "route": "/admin", "access": "signed_in", "story_ids": ["US-0002"]},
        {"origin": "api", "method": "POST", "route": "/api/reports", "access": "anonymous", "story_ids": ["US-0001"]},
        {"origin": "ui", "method": "GET", "route": "/billing", "access": "roles", "roles": ["Billing"], "story_ids": ["US-0003"]},
    ], "retired_rule_ids": ["AR-9"]}
    stale_plan = {"access_rules": [admin, ar(2, "/reports", "signed_in")],
                  "access_changes": {"changed_keys": [k_reports], "retired_keys": [], "acked_keys": [k_reports]}}
    access_keys = ("access_rules", "access_loosenings", "access_baseline", "access_changes")
    ids6 = [c.id for c in _ACCESS_CHECKS]
    wellformed, cover, allowlist, catalog, broader, loosening = ids6

    def state(posture: str = "enforce", touched: Any = ("US-0001", "US-0002"), plan: Any = None,
              user_stories: list[dict[str, Any]] | None = None) -> dict[str, Any]:
        """A run state with the sign-in posture, role catalog, approved specification and plan."""
        spec: dict[str, Any] = {"user_stories": copy.deepcopy(user_stories or stories)}
        if touched is not None:
            spec["touched_story_ids"] = list(touched)
        return {
            "app_auth": {"posture": posture, "auth_mode": "anonymous_list", "anonymous_routes": ["/products", "/products/*"],
                         "roles": [{"value": "Admin", "display_name": "Administrator", "description": ""}]},
            "stages": {"specification": {"status": "approved", "approved_content": spec},
                       "plan": {"status": "not_started", "approved_content": plan}},
        }

    now: dict[str, Any] = {}
    awaited: list[dict[str, Any]] = []

    async def fake_baseline(_thread_id: str, **kw: Any) -> Any:
        """Stub for the access-matrix baseline: records its arguments and returns (or raises) the scripted
        baseline."""
        awaited.append(kw)
        if isinstance(now["baseline"], Exception):
            raise now["baseline"]
        return copy.deepcopy(now["baseline"])

    async def fake_session(_thread_id: str) -> Any:
        """Stub for the session lookup: returns (or raises) the scripted session row."""
        if isinstance(now["session"], Exception):
            raise now["session"]
        return dict(now["session"])

    def go(doc: Any = None, st: Any = "default", stage: tuple = ("plan",), content: dict[str, Any] | None = None,
           baseline: Any = b7, extra: dict[str, str] | None = None) -> tuple[Any, list[tuple[str, str]], dict[str, Any]]:
        """Runs the plan verify with an access-rules draft, a state and a baseline, and returns the result, its
        rows and the content."""
        _reset(one_diagram)
        if doc is not None:
            files[DRAFT_ACCESS_RULES_PATH] = doc if isinstance(doc, str) else json.dumps(doc)
        files.update(extra or {})
        now["baseline"] = baseline
        awaited.clear()
        content = {"x": 1} if content is None else content
        result, rows = _run(stage, content, ran=False, state=state() if st == "default" else st)
        return result, rows, content

    def acc(result: Any) -> dict[str, dict[str, Any]]:
        """The access-block check rows of a result, by id."""
        return {r["id"]: r for r in result.checks if r["id"] in ids6}

    def status(result: Any) -> dict[str, str]:
        """The access-block check statuses of a result, by id."""
        return {i: r["status"] for i, r in acc(result).items()}

    def ids(content: dict[str, Any]) -> list[tuple[str, str, str]]:
        """The access rules in the content as (id, method, route)."""
        return [(r["id"], r["method"], r["route"]) for r in content["access_rules"]]

    def loose(content: dict[str, Any]) -> list[tuple[Any, Any, str]]:
        """The access loosenings in the content as (id, baseline id, kind)."""
        return [(i["id"], i["baseline_id"], i["kind"]) for i in content["access_loosenings"]]

    now["session"] = session
    def _s_good_and_own_rows() -> None:
        """Self-check: a good draft passes every access check, and the prior's own unmerged rows are read
        correctly."""
        # Good draft: the prior's /admin restated (unchanged), /products/{id} added.
        result, _, content = go(good)
        assert result.passed and set(status(result).values()) == {"passed"}, (result.feedback, result.checks)
        assert awaited == [{**session}], awaited
        assert ids(content) == [("AR-1", "GET", "/admin"), ("AR-2", "GET", "/products/{}")], content["access_rules"]
        assert content["access_loosenings"] == []
        assert content["access_baseline"] == {"row_ids": [7], "prior_row_ids": [7], "newest_row_id": 7, "verified_sha": "abc123"}
        assert content["access_changes"] == {"changed_keys": [["ui", "GET", "/products/{}"]], "retired_keys": [], "acked_keys": []}
        assert files[DRAFT_ACCESS_RULES_PATH] == json.dumps(good), "verify never writes the file back"

        # A36/F1: this work branch's own unmerged row is carried, though the checkpoint lost its plan.
        own = {**b7, "own_change_sets": [row9]}
        result, _, content = go(good, baseline=own)
        assert ids(content) == [("AR-1", "GET", "/admin"), ("AR-2", "GET", "/reports"), ("AR-3", "GET", "/products/{}")]
        assert content["access_baseline"] == {"row_ids": [7], "prior_row_ids": [7, 9], "newest_row_id": 7, "verified_sha": "abc123"}
        assert content["access_changes"]["changed_keys"] == [["ui", "GET", "/products/{}"]], content["access_changes"]
        # A36/F2: a stale checkpointed plan changes nothing -- nothing comes from the checkpoint.
        _, _, stale = go(good, st=state(plan=stale_plan), baseline=own)
        assert {k: stale[k] for k in access_keys} == {k: content[k] for k in access_keys}
        assert stale["access_rules"][1]["access"] == "roles"

        # A36: an own row behind a concurrent merged row -- both branches' keys, row 9's AR-2 renumbered.
        billing = ar(2, "/billing", "roles", ("Admin",))
        row8 = row(8, "ai-dev-workflow/s2", [7], [admin, billing], [k_billing])
        merged = {"row_ids": [7, 8], "newest_row_id": 8, "verified_sha": "def456", "rules": [admin, billing],
                  "change_sets": [row7, row8], "own_change_sets": [row9]}
        _, _, content = go(good, baseline=merged)
        assert [(i, r) for i, _, r in ids(content)] == [
            ("AR-1", "/admin"), ("AR-2", "/billing"), ("AR-3", "/reports"), ("AR-4", "/products/{}")], content["access_rules"]
        assert content["access_loosenings"] == []
        assert content["access_baseline"] == {"row_ids": [7, 8], "prior_row_ids": [7, 8, 9], "newest_row_id": 8,
                                              "verified_sha": "def456"}

    def _s_loosening_acks() -> None:
        """Self-check: a loosening an admin approved on an own unmerged row, unchanged since, is not held again;
        without the ack it is."""
        # A36: a loosening an admin approved on an own unmerged row, unchanged since, isn't held again;
        # without the ack it is (loosenings compare with the merged rows, not the prior).
        row9a = row(9, "ai-dev-workflow/t", [7], [ar(1, "/admin", "signed_in", stories=("US-0003",))], [k_admin], acked=[k_admin])
        result, _, content = go(st=state(touched=[]), baseline={**b7, "own_change_sets": [row9a]})
        assert content["access_loosenings"] == [] and status(result)[loosening] == "passed", content["access_loosenings"]
        result, _, content = go(st=state(touched=[]), baseline={**b7, "own_change_sets": [{**row9a, "acked_keys": []}]})
        assert loose(content) == [("AR-1", "AR-1", "signed_in")] and status(result)[loosening] == "advisory"
        # F3: acked, then retired -- the retire is a new change and is held.
        result, _, content = go({"retired_rule_ids": ["AR-1"]}, st=state(touched=[]), baseline={**b7, "own_change_sets": [row9a]})
        assert loose(content) == [(None, "AR-1", "retired")] and content["access_loosenings"][0]["key"] == k_admin
        assert status(result)[loosening] == "advisory" and content["access_changes"]["retired_keys"] == [k_admin]
        # An acked retire that is still retired.
        row9r = row(9, "ai-dev-workflow/t", [7], [], retired=[k_admin], acked=[k_admin])
        _, _, content = go(st=state(touched=[]), baseline={**b7, "own_change_sets": [row9r]})
        assert content["access_rules"] == [] and content["access_loosenings"] == [], content

        # A37: keys normalized on both sides -- a method-less restatement matches the ack of ["ui", "*", "/r"].
        r3_scoped = ar(3, "/r", "roles", ("Admin",), method="*", scoped=True)
        row9s = row(9, "ai-dev-workflow/t", [7], [admin, ar(3, "/r", "roles", ("Admin",), method="*")], [k_r], acked=[k_r])
        norm = {**b7, "rules": [admin, r3_scoped], "change_sets": [{**row7, "rules": [admin, r3_scoped]}],
                "own_change_sets": [row9s]}
        restate = {"rules": [{"origin": "ui", "route": "/R/", "access": "roles", "roles": ["Admin"], "story_ids": ["US-0002"]}]}
        _, _, content = go(restate, st=state(touched=[]), baseline=norm)
        assert [r["method"] for r in content["access_rules"]] == ["GET", "*"], content["access_rules"]
        assert content["access_changes"]["changed_keys"] == [] and content["access_loosenings"] == [], content
        again = {"rules": [{"origin": "ui", "route": "/r", "access": "signed_in", "story_ids": ["US-0002"]}]}
        _, _, content = go(again, st=state(touched=[]), baseline=norm)
        assert loose(content) == [("AR-3", "AR-3", "signed_in")] and content["access_loosenings"][0]["key"] == k_r

        # A42: a story narrowed this ticket fails its carried, broader rule.
        admin_si = ar(1, "/admin", "signed_in")
        result, _, content = go(st=state(touched=["US-0002"]),
                                baseline={**b7, "rules": [admin_si], "change_sets": [{**row7, "rules": [admin_si]}]})
        assert status(result)[broader] == "failed" and "AR-1" in acc(result)[broader]["detail"], result.checks
        assert status(result)[cover] == "passed" and status(result)[loosening] == "passed", result.checks
        # I1: a merged rule citing a story this branch's spec lacks (another session's) is carried, not judged.
        ops = ar(2, "/ops", "roles", ("Admin",), stories=("US-0009",))
        result, _, content = go(good, baseline={**b7, "rules": [admin, ops], "change_sets": [{**row7, "rules": [admin, ops]}]})
        assert result.passed and ids(content)[1] == ("AR-2", "GET", "/ops"), (result.checks, content["access_rules"])

    def _s_bad_and_postures() -> None:
        """Self-check: a bad draft fails every blocking access check but cover, with the loosening advisory,
        under each posture."""
        # Bad draft: every blocking check but cover fails; the loosening is advisory.
        result, _, content = go(bad)
        assert status(result) == {wellformed: "failed", cover: "passed", allowlist: "failed", catalog: "failed",
                                  broader: "failed", loosening: "advisory"}, result.checks
        assert not result.passed and "AR-9" in result.feedback and result.report["access_rules_failed"], result.report
        assert [(i["id"], i["key"], i["before"]["access"], i["after"]["access"]) for i in content["access_loosenings"]] == [
            ("AR-1", k_admin, "roles", "signed_in")], content["access_loosenings"]
        assert acc(result)[loosening]["detail"].startswith("AR-1 (ui GET /admin) loosens its verified rule"), acc(result)
        assert acc(result)[loosening]["detail"].endswith("-- the Plan review needs a repository administrator's approval")

        # A21: a new rule may not launder an untouched story.
        notes = {"origin": "api", "method": "POST", "route": "/api/notes", "access": "signed_in", "story_ids": ["US-0003"]}
        result, _, _ = go({"rules": [*good["rules"], notes]})
        assert status(result)[broader] == "failed" and "US-0003" in acc(result)[broader]["detail"], result.checks
        # A touched story with no rule; the untouched legacy story is never named.
        only_admin = {"rules": [good["rules"][1]]}
        result, _, _ = go(only_admin)
        assert status(result)[cover] == "failed" and "story US-0001" in acc(result)[cover]["detail"]
        assert "US-0003" not in acc(result)[cover]["detail"], acc(result)[cover]
        # A28: a legacy spec -- every live story without stamps, only the stamped changes with them.
        result, _, _ = go(only_admin, st=state(touched=None))
        assert status(result)[cover] == "failed" and all(s in acc(result)[cover]["detail"] for s in ("US-0001", "US-0003"))
        stamped = [{**s, "change": c} for s, c in zip(stories, ("unchanged", "modified", "unchanged"))]
        result, _, _ = go(only_admin, st=state(touched=None, user_stories=stamped))
        assert status(result)[cover] == "passed", acc(result)[cover]
        # A18: the stories and touched ids come from state, never the agent-writable approved spec file.
        forged = {workflow_persistence.SPECIFICATION_APPROVED_PATH: json.dumps({"user_stories": [
            stories[0], {**stories[1], "access": "anonymous", "roles": []}, stories[2]], "touched_story_ids": []})}
        result, _, _ = go(bad, extra=forged)
        assert status(result)[broader] == "failed", result.checks
        result, _, _ = go(only_admin, extra=forged)
        assert status(result)[cover] == "failed" and "US-0001" in acc(result)[cover]["detail"]

        # Preserve: the allowlist isn't judged. Blocked: judged as enforce (A34).
        promo = {"origin": "ui", "method": "GET", "route": "/promo", "access": "anonymous", "story_ids": ["US-0001"]}
        result, _, _ = go({"rules": [*good["rules"], promo]}, st=state("preserve"))
        assert status(result)[allowlist] == "passed", acc(result)[allowlist]
        result, _, _ = go(bad, st=state("blocked"))
        assert "skipped" not in status(result).values() and status(result)[allowlist] == "failed", result.checks

    def _s_baselines_and_files() -> None:
        """Self-check: a known-empty and a structurally unknown baseline."""
        # A56: a known-empty baseline.
        empty = {"row_ids": [], "newest_row_id": None, "verified_sha": None, "rules": [], "change_sets": [], "own_change_sets": []}
        _, _, content = go(good, baseline=empty)
        assert [r["id"] for r in content["access_rules"]] == ["AR-1", "AR-2"] and content["access_loosenings"] == []
        assert content["access_baseline"] == {"row_ids": [], "prior_row_ids": [], "newest_row_id": None, "verified_sha": None}

        # A1/A36: a structurally unknown baseline -- the prior is [], one baseline_unknown item.
        result, _, content = go(good, baseline=None)
        assert result.passed and status(result)[loosening] == "advisory", result.feedback
        assert [i["kind"] for i in content["access_loosenings"]] == ["baseline_unknown"] and content["access_baseline"] is None
        assert [r["id"] for r in content["access_rules"]] == ["AR-1", "AR-2"]
        _, _, content = go(good, st=state(plan=stale_plan), baseline=None)
        assert [r["id"] for r in content["access_rules"]] == ["AR-1", "AR-2"]
        assert [i["kind"] for i in content["access_loosenings"]] == ["baseline_unknown"]
        result, _, content = go(baseline=None)
        assert content["access_rules"] == [] and content["access_loosenings"] == [] and content["access_baseline"] is None
        assert status(result)[loosening] == "passed"
        now["session"] = {**session, "work_branch": ""}
        _, _, content = go(good)
        assert awaited == [] and content["access_baseline"] is None, awaited
        now["session"] = session

    def _s_infra_and_file_states() -> None:
        """Self-check: a transient baseline failure is an infra verdict, and the access-rules file states
        (malformed, missing)."""
        # A1/A45: a transient failure is an infra verdict, after the commit and the write-scope revert.
        scope_calls, commit_calls = write_scope_gate.check_write_scope.calls, git_ops.commit_paths.calls  # type: ignore[attr-defined]
        result, rows, content = go(good, baseline=access_matrix.BaselineUnavailable("GitHub answered 502 twice"))
        assert not result.passed and result.report["infra_error"] == "access_baseline_unavailable", result.report
        assert "502" in result.feedback and "502" in result.report["detail"], result.feedback
        assert rows == [("plan.content_nonempty", "passed"), ("plan.write_scope", "passed"), *((i, "infra") for i in ids6)], rows
        assert write_scope_gate.check_write_scope.calls - scope_calls == 1, "the revert ran first"  # type: ignore[attr-defined]
        assert git_ops.commit_paths.calls - commit_calls == 1, "the draft was committed first"  # type: ignore[attr-defined]
        assert not any(k.startswith("access_") for k in content), content
        now["session"] = RuntimeError("database unavailable")
        result, rows, content = go(good)
        assert result.report["infra_error"] == "access_baseline_unavailable" and rows[-1] == (loosening, "infra"), rows
        assert not any(k.startswith("access_") for k in content)
        now["session"] = session

        # Malformed and missing files: an empty change.
        result, _, content = go("{not json")
        assert status(result)[wellformed] == "failed" and DRAFT_ACCESS_RULES_PATH in result.feedback, result.feedback
        assert [r["id"] for r in content["access_rules"]] == ["AR-1"] and content["access_loosenings"] == []
        result, _, content = go()
        assert status(result)[wellformed] == "passed" and [r["id"] for r in content["access_rules"]] == ["AR-1"]

    def _s_skips_and_early_returns() -> None:
        """Self-check: the access block's skips (posture off, other stages) and its early returns, including an
        unrevertable write-scope failure."""
        # Skips: each with the bad draft -- verify passes, six skipped, no access key.
        for st, stage, detail in (
            (state("off"), ("plan",), "sign-in posture is off: no access rules apply"),
            (None, ("plan",), "no run state to read the sign-in posture from"),
            (state(), ("brownfield-plan", False), "access rules are planned at the plan stage only"),
        ):
            result, _, content = go(bad, st=st, stage=stage)
            assert result.passed, (detail, result.feedback)
            assert [(r["status"], r["detail"]) for r in acc(result).values()] == [("skipped", detail)] * 6, result.checks
            assert not any(k.startswith("access_") for k in content), content

        # A4: a pre-check failure carries the access problems, and the keys still land in the draft.
        draft = {"x": 1, "diagrams_reviewed": [{"name": "arch", "action": "revised", "reason": "r"}]}
        approved = {workflow_persistence.PLAN_APPROVED_PATH: json.dumps({"diagrams": {"status": "present", "values": [
            {"name": "arch", "mermaid_source": "erDiagram\n  A ||--o{ B : has"}]}})}
        result, rows, content = go(bad, content=draft, extra=approved)
        assert not result.passed and rows[-1] == ("plan.revised_claims", "failed"), rows
        assert "claims action='revised'" in result.feedback and "AR-9" in result.feedback, result.feedback
        assert result.report["access_rules_failed"] and content["access_loosenings"][0]["id"] == "AR-1"

        # A4/A45: the early returns after the anchor carry the access keys.
        result, rows, content = go(bad, extra={DRAFT_STEPS_PATH: "{"})
        assert not result.passed and ("plan.steps_json", "failed") in rows, rows
        assert content["access_rules"] and content["access_loosenings"][0]["id"] == "AR-1", content
        assert result.report["access_rules_failed"], result.report

        async def _unrevertable(*_a: Any, **_k: Any) -> write_scope_gate.WriteScopeOutcome:
            """Stub for the write-scope check that fails on an application file."""
            return write_scope_gate.WriteScopeOutcome(passed=False, violating_paths=["src/app.py"], changed_paths=["src/app.py"])

        with patch.object(write_scope_gate, "check_write_scope", _unrevertable):
            result, rows, content = go(bad)
        assert rows == [("plan.content_nonempty", "passed"), ("plan.write_scope", "failed"), (wellformed, "failed"),
                        (cover, "passed"), (allowlist, "failed"), (catalog, "failed"), (broader, "failed"),
                        (loosening, "advisory")], rows
        assert "outside plan's write scope" in result.feedback and "AR-9" in result.feedback, result.feedback
        assert all(k in content for k in access_keys) and result.report["access_rules_failed"], result.report
        result, rows, content = go(bad, content={})
        assert rows == [("plan.content_nonempty", "failed")] and not any(k.startswith("access_") for k in content)

    with patch.object(access_matrix, "baseline", fake_baseline), patch.object(session_store, "get_session", fake_session):
        _s_good_and_own_rows()
        _s_loosening_acks()
        _s_bad_and_postures()
        _s_baselines_and_files()
        _s_infra_and_file_states()
        _s_skips_and_early_returns()
    print("diagram_gate access-rules self-check: ok")


# Task 13b: one line per DISTINCT rejection reason inside verify_plan_diagrams below, including
# every reason folded into check_plan_linkage/check_wireframe_ac_ids/check_ui_wireframe_coverage/
# check_plan_step_wireframe_coverage/check_wireframe/_render_one -- check_plan_linkage/_render_one
# (minus the diagram-name regex it borrows) are defined in THIS file; check_wireframe and the other
# three linkage checks live in gates/wireframe_linkage_checks.py (imported above, 2026-09-29) so the
# sandbox's same-turn Stop hooks can run them directly instead of a hand-ported JS copy -- still
# first-party pipeline code, not out-of-scope delegation the way write_scope_gate.py's delegation to
# ac_coverage_gate.py is. The 8 WIREFRAME_FORBIDDEN patterns are one rule ("must be self-contained/
# safe"), not eight -- same granularity write_scope_gate.py's _is_test_path regex family gets. A
# render failure classified
# as infrastructure (mmdc/Chromium broken, not a genuine Mermaid syntax error) is deliberately
# NOT a rule here -- the model cannot fix its own sandbox's browser install, and the gate itself
# never blames it for one (see _looks_like_infra_failure).
PLAN_HARD_RULES: tuple[str, ...] = (
    "Never submit empty plan content -- a draft that never produced a real plan (e.g. stuck on "
    "clarifying questions) is rejected outright.",
    "Every id you name in a step's removes_ids must actually exist in the spec ledger -- an "
    "invented or mistyped id is rejected.",
    "Every id you name in a step's removes_ids must be RETIRED, not live -- live/active scope "
    "belongs in ac_ids, never in removes_ids.",
    "If this ticket retires a criterion an earlier run already delivered (its code, tests, and "
    "UI already exist), some plan step must name it (or its parent story) in removes_ids and "
    "describe the removal work -- a delivered-then-retired criterion cannot just be dropped.",
    "Every feature step must cite at least one live US-####.# acceptance-criterion id in "
    "ac_ids, unless it is kind='infrastructure' -- a step with no citations and no "
    "infrastructure kind is rejected.",
    "Every acceptance-criterion id a step cites in ac_ids must be a real id copied verbatim "
    "from the approved Specification's ledger -- an invented or mistyped id is rejected.",
    "A step whose every cited criterion is retired or deferred implements out-of-ticket scope "
    "and must be dropped from the plan entirely.",
    "A step may not mix live and non-live (retired/deferred) criteria in ac_ids -- ac_ids may "
    "only name LIVE criteria; move a retired criterion's citation to removes_ids and drop "
    "deferred scope from the plan altogether.",
    "A new or materially changed step may not cite only already-delivered (completed) criteria "
    "-- completed criteria are never re-planned; either carry the prior step over verbatim "
    "(identical description) or drop it. Work this ticket's own criteria need goes in a step "
    "that cites them; delivered behaviour stands unless this ticket rewords its criterion.",
    "Every one of this ticket's own undelivered, live criteria must be cited by ac_ids in at "
    "least one plan step -- an eligible criterion with no covering step is rejected.",
    "Every acceptance-criterion id a wireframe cites in its ac_ids must be a real id from the "
    "approved Specification's ledger, copied verbatim -- an invented or mistyped id is "
    "rejected.",
    "Every wireframe must cite at least one ac_id -- a wireframe with an empty ac_ids list is "
    "rejected, since the e2e stage has nothing to match it against.",
    "Every criterion the approved Specification marks ui_related must be cited by at least one "
    "wireframe's ac_ids -- a UI-facing requirement with zero wireframe evidence is rejected.",
    "Every plan step marked ui_related must be cited by at least one wireframe's ac_ids -- a "
    "UI-facing step with zero wireframe evidence is rejected.",
    "Every wireframe's screen name must be a plain filename (letters, digits, underscore, "
    "hyphen only).",
    "Every wireframe's HTML must stay under 30 KB -- simplify an oversized wireframe rather "
    "than submit it.",
    "Every wireframe must actually be an HTML page (contain an <html>, <body>, or <div> tag) "
    "-- prose with no markup is rejected.",
    "Every wireframe must be fully self-contained, inline-styled HTML with no <script> tags, "
    "inline on*= event handlers, external URLs or stylesheets, javascript:/vbscript:/data:/"
    "file: URLs, embedding/navigation elements (iframe/object/embed/base/form), or "
    "<meta http-equiv> overrides.",
    "Every diagram's name must be a plain filename (letters, digits, underscore, hyphen only).",
    "Every diagram's Mermaid source must actually render -- a real parse/syntax error must be "
    "fixed before this stage can pass (an infrastructure failure in the renderer itself is not "
    "held against you).",
    "Every ac_id in steps.json's scaffold_provided_criteria must be a live acceptance criterion "
    "copied verbatim from the approved Specification, listed once -- an invented, retired, deferred "
    "or repeated id is rejected, and so is a list naming every criterion this ticket still owes "
    "(at least one must need feature code).",
)


PLAN_CONTENT_NONEMPTY = Check(
    "plan.content_nonempty", "Plan content present",
    "Checks the draft actually produced a plan. An empty draft usually means the model got stuck "
    "asking clarifying questions, so there is nothing to verify.",
    "blocking",
)
PLAN_WRITE_SCOPE = Check(
    "plan.write_scope", "Edits stay in the plan scratch area",
    "Checks the plan stage only changed files under .ai-dev-workflow/plan/_draft/. Planning must "
    "never touch application code, the approved specification or the spec ledger.",
    "blocking",
)
PLAN_STEPS_JSON = Check(
    "plan.steps_json", "Plan steps file is well-formed",
    "Checks _draft/steps.json exists, is valid JSON and every step matches the plan-step shape. "
    "Every later check reads the steps from this file.",
    "collected", "always",
)
PLAN_AUDIT_FULL_READ = Check(
    "plan.audit_full_read", "Audit read every plan step",
    "Checks the audit session's transcript proves it read the whole steps.json file, so a review "
    "can't sign off on steps it never looked at.",
    "collected", "only when the audit runs",
    needs_audit=True,
)
PLAN_LEDGER_SYNC = Check(
    "plan.ledger_sync", "Plan steps recorded in the ledger",
    "Checks each step's id is new or matches an existing plan step, retired steps stay retired, and "
    "records the steps in the ledger so later stages can trace work back to its plan step.",
    "collected", "always",
)
PLAN_MANIFEST_JSON = Check(
    "plan.manifest_json", "Wireframe and diagram manifest matches the files",
    "Checks _draft/manifest.json is valid and lists every wireframe and diagram file on disk, and "
    "only those, so nothing is silently dropped or left behind.",
    "collected", "always",
)
PLAN_VISUAL_RETIREMENT = Check(
    "plan.visual_retirement", "Retired screens and flows are retired",
    "Checks that a wireframe or user-flow diagram whose criteria were all retired is itself marked "
    "retired, instead of lingering as a picture of removed scope.",
    "collected", "always",
)
PLAN_VISUAL_REVIEW_CURRENT = Check(
    "plan.visual_review_current", "Changed visuals were re-reviewed",
    "Checks that every existing diagram or wireframe affected by this run's specification changes "
    "was explicitly revised or confirmed current, so outdated pictures don't slip through.",
    "collected", "only when the audit runs",
    needs_audit=True,
)
PLAN_VISUAL_FILES_READABLE = Check(
    "plan.visual_files_readable", "Wireframe and diagram files readable",
    "Checks every wireframe and diagram listed in the manifest can actually be read from the draft "
    "folder.",
    "collected", "always",
)
PLAN_REVISED_CLAIMS = Check(
    "plan.revised_claims", "Claimed revisions really changed",
    "Checks that a diagram or wireframe the plan says it 'revised' actually differs from the last "
    "approved version, rather than trusting the label.",
    "collected", "always",
)
PLAN_STEP_LINKAGE = Check(
    "plan.step_linkage", "Steps trace to acceptance criteria",
    "Checks every plan step cites real, live acceptance criteria (or is infrastructure), removal "
    "steps name what they remove, and every open criterion of this ticket is covered by a step.",
    "collected", "always",
)
PLAN_WIREFRAME_AC_IDS = Check(
    "plan.wireframe_ac_ids", "Wireframe citations are real",
    "Checks every acceptance-criterion id a wireframe cites exists in the specification ledger, so "
    "a typo can't link a screen to nothing.",
    "collected", "only when the plan has wireframes",
)
PLAN_WIREFRAME_HAS_AC_IDS = Check(
    "plan.wireframe_has_ac_ids", "Every wireframe cites a criterion",
    "Checks each wireframe cites at least one acceptance criterion, so end-to-end tests have "
    "something to match the screen against.",
    "collected", "only when the plan has wireframes",
)
PLAN_UI_WIREFRAME_COVERAGE = Check(
    "plan.ui_wireframe_coverage", "UI criteria have wireframes",
    "Checks every user-interface acceptance criterion in the specification is shown by at least one "
    "wireframe.",
    "collected", "always",
)
PLAN_STEP_WIREFRAME_COVERAGE = Check(
    "plan.step_wireframe_coverage", "UI steps have wireframes",
    "Checks every plan step marked as user-interface work is shown by at least one wireframe.",
    "collected", "always",
)
PLAN_WIREFRAME_HTML = Check(
    "plan.wireframe_html", "Wireframes are safe, self-contained HTML",
    "Checks each wireframe has a safe file name, stays under the size limit, is real HTML and has "
    "no scripts, event handlers or external resources.",
    "collected", "only when the plan has wireframes",
)
PLAN_WIREFRAME_TESTIDS = Check(
    "plan.wireframe_testids", "Changed screens' wireframes name their elements",
    "Checks each wireframe citing a criterion this ticket adds, changes or reopens declares data-testids, "
    "so the code stage and its tests share the wireframe's element names.",
    "collected", "only at the plan stage, when a wireframe cites a criterion this ticket touches",
)
PLAN_MERMAID_RENDER = Check(
    "plan.mermaid_render", "Diagrams render",
    "Renders every Mermaid diagram with the real renderer; a syntax error fails the check. A broken "
    "renderer is reported as an infrastructure problem, not held against the plan.",
    "collected", "only when the plan has diagrams",
)
PLAN_SCAFFOLD_PROVIDED = Check(
    "plan.scaffold_provided", "Scaffold-provided criteria are real",
    "Checks every criterion the plan marks as delivered by the scaffold itself is a live acceptance "
    "criterion. Only those criteria's tests may pass before implementation.",
    "collected", "only when the plan marks criteria the scaffold provides",
)
# Auth Phase 2 (P14, P9): the plan's access rules, judged by access_rules and recorded by
# _check_access_rules right after the write-scope revert (A4, A45).
_ACCESS_CONDITION = "only at the plan stage, while this repository's sign-in is enforced or preserved"
# The postures whose prompts carry the access rules (and whose plan verify judges them).
ACCESS_RULE_POSTURES = ("enforce", "preserve")
PLAN_ACCESS_RULES_WELLFORMED = Check(
    "plan.access_rules_wellformed", "Access rules are well-formed",
    "Checks _draft/access-rules.json parses, every rule names a real origin, method, access and at "
    "least one real story, and the ticket's changes resolve against the live rules: no invented or "
    "retired id, no two rules on one route.",
    "collected", _ACCESS_CONDITION,
)
PLAN_ACCESS_RULES_COVER_STORIES = Check(
    "plan.access_rules_cover_stories", "Changed stories have access rules",
    "Checks every story this ticket changes that has a route is cited by at least one access rule, "
    "so nobody's access to a new or changed screen is left undecided.",
    "collected", _ACCESS_CONDITION,
)
PLAN_ANONYMOUS_WITHIN_ALLOWLIST = Check(
    "plan.anonymous_within_allowlist", "Public routes are on the allowlist",
    "Checks every anonymous rule's route is on the repository's anonymous allowlist where sign-in is "
    "enforced. A public route the allowlist doesn't name is a policy conflict, not a rule.",
    "collected", _ACCESS_CONDITION,
)
PLAN_ROLES_IN_CATALOG = Check(
    "plan.roles_in_catalog", "Rule roles come from the role catalog",
    "Checks every role an access rule names is exactly a value in this repository's role catalog.",
    "collected", _ACCESS_CONDITION,
)
PLAN_RULE_NOT_BROADER_THAN_STORY = Check(
    "plan.rule_not_broader_than_story", "Rules are no broader than their stories",
    "Checks no access rule, carried ones included, lets more people in than every story it cites "
    "allows, and a rule this ticket changes cites only this ticket's stories or the ones it already cited.",
    "collected", _ACCESS_CONDITION,
)
PLAN_NO_LOOSENING_VS_VERIFIED = Check(
    "plan.no_loosening_vs_verified", "Access no looser than verified",
    "Lists every route the plan opens wider than the repository's verified access rules: a role added, "
    "a route made public or open to every signed-in user, own-records-only dropped or a rule retired. "
    "Never fails verify; the Plan review needs a repository administrator's approval for each.",
    "advisory", _ACCESS_CONDITION,
)
# Recorded in this order (A45).
_ACCESS_CHECKS: tuple[Check, ...] = (
    PLAN_ACCESS_RULES_WELLFORMED, PLAN_ACCESS_RULES_COVER_STORIES, PLAN_ANONYMOUS_WITHIN_ALLOWLIST,
    PLAN_ROLES_IN_CATALOG, PLAN_RULE_NOT_BROADER_THAN_STORY, PLAN_NO_LOOSENING_VS_VERIFIED,
)
VERIFY_CHECKS: tuple[Check, ...] = (
    PLAN_CONTENT_NONEMPTY, PLAN_WRITE_SCOPE, *_ACCESS_CHECKS, PLAN_STEPS_JSON, PLAN_AUDIT_FULL_READ, PLAN_LEDGER_SYNC,
    PLAN_MANIFEST_JSON, PLAN_VISUAL_RETIREMENT, PLAN_VISUAL_REVIEW_CURRENT, PLAN_VISUAL_FILES_READABLE,
    PLAN_REVISED_CLAIMS, PLAN_STEP_LINKAGE, PLAN_SCAFFOLD_PROVIDED, PLAN_WIREFRAME_AC_IDS,
    PLAN_WIREFRAME_HAS_AC_IDS, PLAN_UI_WIREFRAME_COVERAGE, PLAN_STEP_WIREFRAME_COVERAGE, PLAN_WIREFRAME_HTML,
    PLAN_WIREFRAME_TESTIDS, PLAN_MERMAID_RENDER,
)

def _parse_steps_doc(
    raw: str | None,
) -> tuple[str | None, list[dict[str, Any]], list[Any], list[dict[str, Any]]]:
    """steps.json, parsed and validated against schemas.PlanStep / ScaffoldProvidedCriterion.
    Returns (the first problem or None, validated steps, retired_step_ids, scaffold_provided). Pure."""
    from ..schemas import PlanStep, ScaffoldProvidedCriterion

    if raw is None:
        return (
            f"{DRAFT_STEPS_PATH} does not exist -- create it with your file tools, shaped "
            '{"plan_steps": [...], "retired_step_ids": [...]}.'
        ), [], [], []
    try:
        doc = json.loads(raw)
    except json.JSONDecodeError as exc:
        return f"{DRAFT_STEPS_PATH} is not valid JSON: {exc}. Fix it and resubmit.", [], [], []
    if not isinstance(doc, dict):
        return f"{DRAFT_STEPS_PATH} must be a JSON object with 'plan_steps'/'retired_step_ids' keys.", [], [], []

    raw_steps = doc.get("plan_steps")
    retired_step_ids = doc.get("retired_step_ids") or []
    if not isinstance(raw_steps, list):
        return f"{DRAFT_STEPS_PATH}'s 'plan_steps' must be a list.", [], [], []
    validated: list[dict[str, Any]] = []
    for i, raw_step in enumerate(raw_steps):
        try:
            validated.append(PlanStep.model_validate(raw_step).model_dump())
        except Exception as exc:  # noqa: BLE001 -- surfaced as actionable feedback, never a crash
            return f"{DRAFT_STEPS_PATH}'s plan_steps[{i}] does not match the PlanStep shape: {exc}", [], [], []
    try:
        scaffold_provided = [
            ScaffoldProvidedCriterion.model_validate(e).model_dump()
            for e in doc.get("scaffold_provided_criteria") or []
        ]
    except Exception as exc:  # noqa: BLE001 -- surfaced as actionable feedback, never a crash
        return (
            f"{DRAFT_STEPS_PATH}'s scaffold_provided_criteria must be a list of "
            f'{{"ac_id": "US-####.#", "reason": "..."}} objects: {exc}'
        ), [], [], []
    provided_ids = [e["ac_id"] for e in scaffold_provided]
    duplicates = sorted({i for i in provided_ids if provided_ids.count(i) > 1})
    if duplicates:
        return (
            f"{DRAFT_STEPS_PATH}'s scaffold_provided_criteria lists {', '.join(duplicates)} more than once -- list each criterion once."
        ), [], [], []
    return None, validated, retired_step_ids, scaffold_provided


async def _audit_full_read(
    provider: SandboxProvider, thread_id: str, raw: str, *, run_id: str, lap: int, stage_key: str, chat_provider: str,
    log: CheckLog | None,
) -> tuple[bool | None, str | None]:
    """Part 3's review-depth safety net: did the AUDIT session for `stage_key` read all of steps.json?
    Per-lap audit role key, not the bare "audit" label -- identical fix and reasoning to graph.py's
    _verify_specification_ledger (2026-09-18, session 6244ef47): the cache is keyed
    `audit-{run_id}-{lap}`, so the bare label returned None on every lap and this gate's fail-closed
    branch rejected a plan the audit HAD fully read. Returns (fully_reviewed, infra problem or None)."""
    audit_role = chat_model.lap_role("audit", run_id, lap)
    session_id = chat_model.get_session_id(thread_id, stage_key, audit_role, provider=chat_provider)
    evidence: bool | None = None
    if session_id is not None:
        total_lines = raw.count("\n") + 1
        evidence = await chat_model.read_full_file_reads(
            provider, thread_id, session_id, DRAFT_STEPS_PATH, total_lines, active_provider=chat_provider
        )
    # A provider that CAN prove this (Claude) but produced nothing to check -- no cached session
    # id for this lap's audit role, or its transcript unreadable -- is a platform fault, surfaced
    # as an infra_error verdict (spends config.VERIFY_INFRA_RETRY_CAP, never the stage's own
    # laps) rather than collapsing into fully_reviewed=False, which is indistinguishable from a
    # genuine partial read. None under a provider that structurally cannot verify transcripts
    # (Copilot) stays fail-open: sync_plan_ledger skips the check. A bool is real evidence.
    if evidence is None and chat_model.provider_can_verify_transcripts(chat_provider):
        problem = chat_model.transcript_unreadable_feedback(stage_key, audit_role, session_id)
        if log is not None:
            log.infra(PLAN_AUDIT_FULL_READ, problem)
        return None, problem
    if log is not None:
        if evidence is None:
            log.skipped(PLAN_AUDIT_FULL_READ, f"{chat_provider} transcripts can't be verified")
        elif evidence:
            log.passed(PLAN_AUDIT_FULL_READ)
        else:
            log.failed(PLAN_AUDIT_FULL_READ, f"the audit session did not read all of {DRAFT_STEPS_PATH}")
    return evidence, None


async def _load_and_sync_plan_steps(
    provider: SandboxProvider,
    thread_id: str,
    run_id: str,
    stage_key: str,
    chat_provider: str,
    has_audit_role: bool,
    lap: int,
    *,
    log: CheckLog | None = None,
    audit_skip_reason: str = "",
) -> tuple[dict[str, Any] | None, list[str], list[dict[str, Any]], str | None]:
    """File-based-editing plan, Part 2 sect. 5/6: reads _draft/steps.json, validates each entry
    against schemas.PlanStep (and each scaffold_provided_criteria entry against
    schemas.ScaffoldProvidedCriterion), computes `fully_reviewed` (Part 3's review-depth safety net,
    targeting the AUDIT session for `stage_key` -- `has_audit_role=False` skips this entirely, the
    audit-role carve-out a stage with no audit pass, e.g. a brownfield baseline pass, needs so it
    can ever pass verify at all), and calls sync_plan_ledger. Persists the ledger and writes the
    ledger-resolved content back to steps.json on success (mirrors Part 1's identical write-back
    for draft-specification.json).

    Returns (resolved steps.json doc {plan_steps, retired_step_ids, scaffold_provided_criteria} or
    None on failure, problems, ledger_entries, infra_error) --
    ledger_entries is always returned, even on failure, so the caller's later checks (stale-review's
    spec-changed delta) can still compute against it. `infra_error` is None for every content
    verdict and a report["infra_error"] code when the platform could not produce the evidence a
    check needed (today: the audit session's transcript for the full-read proof) -- the caller
    routes that onto the infra-retry budget instead of the stage's own verify laps.

    `lap` is the stage's pre-increment verify_cycle_count, threaded from make_verify_node, so the
    audit session lookup below keys on the same `audit-{run_id}-{lap}` string make_audit_node used.

    `log` records this helper's own steps/audit/ledger rows (None = not recording);
    `audit_skip_reason` is the audit row's detail when `has_audit_role` is False.
    """
    raw = await repo_files.read_repo_file(provider, thread_id, DRAFT_STEPS_PATH)
    ledger_entries = await spec_ledger.load_ledger(provider, thread_id)
    problem, validated, retired_step_ids, scaffold_provided = _parse_steps_doc(raw)
    if problem is not None:
        if log is not None:
            log.failed(PLAN_STEPS_JSON, problem)
        return None, [problem], ledger_entries, None
    if log is not None:
        log.passed(PLAN_STEPS_JSON)

    fully_reviewed: bool | None = None
    if not has_audit_role and log is not None:
        log.skipped(PLAN_AUDIT_FULL_READ, audit_skip_reason)
    if has_audit_role:
        assert raw is not None  # a None raw returned above
        fully_reviewed, infra_problem = await _audit_full_read(
            provider, thread_id, raw, run_id=run_id, lap=lap, stage_key=stage_key, chat_provider=chat_provider, log=log,
        )
        if infra_problem is not None:
            return None, [infra_problem], ledger_entries, "audit_transcript_unreadable"

    sync_result = spec_ledger.sync_plan_ledger(
        ledger_entries, validated, run_id, retired_step_ids=retired_step_ids, fully_reviewed=fully_reviewed,
    )
    if not sync_result.passed:
        if log is not None:
            log.failed(PLAN_LEDGER_SYNC, "; ".join(sync_result.reasons))
        return None, sync_result.reasons, ledger_entries, None
    if log is not None:
        log.passed(PLAN_LEDGER_SYNC)
    await spec_ledger.save_ledger(provider, thread_id, sync_result.updated_entries)
    resolved = [
        e for e in sync_result.updated_entries
        if e.get("kind") == "plan_step" and e.get("status") in ("active", "revised")
    ]
    resolved_doc = {
        "plan_steps": [spec_ledger.plan_step_from_entry(e) for e in resolved],
        "retired_step_ids": retired_step_ids,
        "scaffold_provided_criteria": scaffold_provided,
    }
    await repo_files.write_repo_file(provider, thread_id, DRAFT_STEPS_PATH, json.dumps(resolved_doc, indent=2))
    return resolved_doc, [], sync_result.updated_entries, None


def _validated_manifest_refs(doc: dict[str, Any]) -> tuple[list[dict[str, Any]], list[dict[str, Any]], list[str]]:
    """manifest.json's wireframe and diagram entries, each validated against
    schemas.PlanWireframeRef/PlanDiagramRef and dumped; an entry that doesn't match is a problem
    naming its index. Returns (wireframe_refs, diagram_refs, problems)."""
    from ..schemas import PlanDiagramRef, PlanWireframeRef

    problems: list[str] = []
    wireframe_refs: list[dict[str, Any]] = []
    for i, wf in enumerate(doc.get("wireframes") or []):
        try:
            wireframe_refs.append(PlanWireframeRef.model_validate(wf).model_dump())
        except Exception as exc:  # noqa: BLE001
            problems.append(f"manifest.json's wireframes[{i}] does not match the expected shape (screen/ac_ids): {exc}")
    diagram_refs: list[dict[str, Any]] = []
    for i, d in enumerate(doc.get("diagrams") or []):
        try:
            diagram_refs.append(PlanDiagramRef.model_validate(d).model_dump())
        except Exception as exc:  # noqa: BLE001
            problems.append(f"manifest.json's diagrams[{i}] does not match the expected shape (name/kind/ac_ids): {exc}")
    return wireframe_refs, diagram_refs, problems


async def _listed_stems(provider: SandboxProvider, thread_id: str, directory: str, suffix: str) -> set[str]:
    """The names, `suffix` stripped, of the files in sandbox `directory` ending in `suffix` (`ls` as
    agent:verify; a missing directory lists nothing)."""
    listing = await provider.exec_in_sandbox(thread_id, f"ls {shlex.quote(directory)} 2>/dev/null", runs_as="agent:verify")
    return {
        line.strip()[: -len(suffix)] for line in (listing.stdout or "").splitlines() if line.strip().endswith(suffix)
    }


async def _load_and_check_manifest(
    provider: SandboxProvider, thread_id: str,
) -> tuple[dict[str, Any] | None, list[str]]:
    """File-based-editing plan, Part 2 sect. 6: reads _draft/manifest.json, validates each entry
    against schemas.PlanDiagramRef/PlanWireframeRef, and checks disk-vs-manifest consistency --
    every file in _draft/wireframes//_draft/diagrams/ must be listed in manifest.json (current or
    explicitly retired), and vice versa (no ledger needed for this direction -- see the plan's own
    YAGNI reasoning: nothing downstream cites a "wireframe id" for cross-run provenance the way
    plan steps/ACs are). Returns (manifest-shaped dict or None on failure, problems).
    """
    raw = await repo_files.read_repo_file(provider, thread_id, DRAFT_MANIFEST_PATH)
    if raw is None:
        return None, [
            f"{DRAFT_MANIFEST_PATH} does not exist -- create it with your file tools, shaped "
            '{"wireframes": [...], "diagrams": [...], "retired_wireframe_screens": [...], '
            '"retired_diagram_names": [...]}.'
        ]
    try:
        doc = json.loads(raw)
    except json.JSONDecodeError as exc:
        return None, [f"{DRAFT_MANIFEST_PATH} is not valid JSON: {exc}. Fix it and resubmit."]
    if not isinstance(doc, dict):
        return None, [f"{DRAFT_MANIFEST_PATH} must be a JSON object."]

    wireframe_refs, diagram_refs, problems = _validated_manifest_refs(doc)
    if problems:
        return None, problems

    retired_wireframe_screens = set(doc.get("retired_wireframe_screens") or [])
    retired_diagram_names = set(doc.get("retired_diagram_names") or [])

    # Disk<->manifest.json orphan sweep (both directions, both artifact kinds): the listing itself
    # needs sandbox access (this function has it; gates/wireframe_linkage_checks.py deliberately
    # does not), but the pure set-difference/message logic moved there (2026-09-29, Task 9) so
    # check-plan-schema-stop.mjs can shell out to the REAL implementation instead of a hand-ported
    # JS copy. DRAFT_WIREFRAMES_DIR/DRAFT_DIAGRAMS_DIR here are the same values that module's own
    # DRAFT_WIREFRAMES_DIR/DRAFT_DIAGRAMS_DIR constants hardcode -- no import between the two (see
    # that module's own header for why), so its messages read identically to this function's own.
    disk_wireframe_screens = await _listed_stems(provider, thread_id, DRAFT_WIREFRAMES_DIR, ".html")
    manifest_wireframe_screens = {wf["screen"] for wf in wireframe_refs}

    disk_diagram_names = await _listed_stems(provider, thread_id, DRAFT_DIAGRAMS_DIR, ".mmd")
    manifest_diagram_names = {d["name"] for d in diagram_refs}

    problems += check_manifest_orphans(
        disk_wireframe_screens, manifest_wireframe_screens, retired_wireframe_screens,
        disk_diagram_names, manifest_diagram_names, retired_diagram_names,
    )

    if problems:
        return None, problems
    return {
        "wireframes": wireframe_refs,
        "diagrams": diagram_refs,
        "retired_wireframe_screens": sorted(retired_wireframe_screens),
        "retired_diagram_names": sorted(retired_diagram_names),
    }, []


async def access_baseline(thread_id: str) -> access_matrix.Baseline | None:
    """This session's verified-rules baseline (P8, A1, A36), read from the DB host-side: the session
    row names the repo and both branches, access_matrix.baseline folds the merged rows and returns
    this work branch's own unmerged ones. None (structurally unknown) when the row or any of the four
    is missing -- a missing work branch would hide this branch's own rows, so it fails closed.
    BaselineUnavailable for a transient failure, and for any unexpected error (fail closed on the
    infra budget, never an empty prior)."""
    try:
        row = await session_store.get_session(thread_id)
    except Exception as exc:  # noqa: BLE001 -- any DB failure is transient here
        raise access_matrix.BaselineUnavailable(f"the session row could not be read: {exc}") from exc
    names = {k: (row or {}).get(k) for k in ("owner", "repo", "source_branch", "work_branch")}
    if not all(names.values()):
        logger.warning("access baseline unknown: the session row lacks %s",
                       ", ".join(k for k, v in names.items() if not v))
        return None
    try:
        return await access_matrix.baseline(thread_id, **names)
    except access_matrix.BaselineUnavailable:
        raise
    except Exception as exc:  # noqa: BLE001 -- a bug fails closed on the infra budget
        logger.exception("access baseline read failed unexpectedly")
        raise access_matrix.BaselineUnavailable(f"the access baseline read failed: {exc}") from exc


def prior_fold(baseline: access_matrix.Baseline | None) -> access_rules.FoldResult:
    """The rules this ticket plans against (P5, A36): the merged rows plus this work branch's own
    unmerged rows, folded in verified order (ascending row id). Nothing from the checkpoint. Pure."""
    if baseline is None:
        return {"rules": [], "row_ids": []}
    rows = sorted([*baseline["change_sets"], *baseline["own_change_sets"]], key=lambda cs: cs["row_id"])
    return access_rules.fold_rows(rows)


def _approved_on_own_row(item: dict[str, Any], own_rows: list[access_rules.ChangeSet], rules: list[dict[str, Any]]) -> bool:
    """Whether an admin already approved exactly this loosening on one of this work branch's
    unmerged rows (A36, A37): the row acked the item's key and holds the same change -- the key
    retired with no rule on it now, or a rule on it granting what the resolved rule grants."""
    if item.get("key") is None:  # baseline_unknown is never dropped
        return False
    key = tuple(item["key"])
    now = next((r for r in rules if r.get("id") == item.get("id")), None)
    for row in own_rows:
        if key not in {tuple(k) for k in row.get("acked_keys") or []}:
            continue
        if item.get("kind") == "retired":
            if _retire_still_holds(row, key, rules):
                return True
        elif now is not None and any(_same_grant(r, key, now) for r in row.get("rules") or []):
            return True
    return False


def _retire_still_holds(row: access_rules.ChangeSet, key: tuple, rules: list[dict[str, Any]]) -> bool:
    """Whether `row` retired `key` and no resolved rule sits on that key now."""
    return key in {tuple(k) for k in row.get("retired_keys") or []} and not any(
        access_rules.rule_key(r) == key for r in rules)


def _same_grant(rule: dict[str, Any], key: tuple, now: dict[str, Any]) -> bool:
    """Whether a row's `rule` is on `key` and grants exactly what the resolved rule `now` grants
    (access, roles as a set, resource scoping)."""
    return (
        access_rules.rule_key(rule) == key and rule.get("access") == now.get("access")
        and set(rule.get("roles") or []) == set(now.get("roles") or [])
        and bool(rule.get("resource_scoped")) == bool(now.get("resource_scoped"))
    )


_BASELINE_UNREADABLE = "this repository's verified access rules couldn't be read: "


def _access_rules_skip(stage_key: str, state: Mapping[str, Any] | None) -> tuple[str | None, dict[str, Any]]:
    """Why the access-rule checks are skipped (outside the plan stage, with no state, or under
    posture off), or None; and the resolved app_auth when it was read."""
    app_auth: dict[str, Any] = {}
    skip = ("access rules are planned at the plan stage only" if stage_key != "plan"
            else "no run state to read the sign-in posture from" if state is None else None)
    if skip is None:
        from ..graph import get_app_auth  # local import: graph.py imports this module

        app_auth = get_app_auth(state)  # type: ignore[arg-type]
        if app_auth.get("posture") == "off":
            skip = "sign-in posture is off: no access rules apply"
    return skip, app_auth


def _read_access_rules_doc(raw: str | None) -> tuple[Any, list[str]]:
    """`_draft/access-rules.json`, or an empty change with a well-formedness problem when it is bad
    JSON or a bad shape. Returns (doc, wellformed problems). Pure."""
    doc, wellformed = AccessRulesFile(), []
    if raw is not None:
        try:
            doc = AccessRulesFile.model_validate_json(raw)
        except ValueError as exc:  # bad JSON or a bad shape: an empty change
            wellformed.append(f"{DRAFT_ACCESS_RULES_PATH} is not a valid access-rules file -- shape it "
                              f'{{"rules": [...], "retired_rule_ids": [...]}}: {exc}')
    return doc, wellformed


def _spec_stories(state: Mapping[str, Any] | None) -> tuple[dict[str, Any], Any]:
    """The checkpointed specification's stories by id and the ids this ticket touches -- never a
    repo file (A18). Pure."""
    spec = ((state.get("stages") or {}).get("specification") or {}).get("approved_content")  # type: ignore[union-attr]
    spec = spec if isinstance(spec, dict) else {}
    stories = {s["id"]: s for s in spec.get("user_stories") or [] if isinstance(s, dict) and s.get("id")}
    return stories, spec_ledger.touched_story_ids(spec)


def _write_access_keys(
    content_dict: dict[str, Any], *, resolved: list[dict[str, Any]], loosened: list[dict[str, Any]],
    baseline: access_matrix.Baseline | None, fold: Any, changes: Any,
) -> None:
    """`access_rules` / `access_loosenings` / `access_baseline` / `access_changes` into the draft."""
    content_dict["access_rules"] = resolved
    content_dict["access_loosenings"] = loosened
    content_dict["access_baseline"] = None if baseline is None else {
        "row_ids": baseline["row_ids"], "prior_row_ids": fold["row_ids"],
        "newest_row_id": baseline["newest_row_id"], "verified_sha": baseline["verified_sha"],
    }
    content_dict["access_changes"] = {
        "changed_keys": changes["changed_keys"], "retired_keys": changes["retired_keys"], "acked_keys": [],
    }


def _unapproved_loosenings(baseline: access_matrix.Baseline | None, resolved: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Loosenings compare with the merged rows, never the prior (P9, A36), minus those an admin
    already approved on one of this work branch's unmerged rows."""
    loosened = access_rules.loosenings(None if baseline is None else baseline["rules"], resolved)
    if baseline is not None:
        loosened = [i for i in loosened if not _approved_on_own_row(i, baseline["own_change_sets"], resolved)]
    return loosened


def _log_blocking_rows(log: CheckLog, blocking: Any) -> None:
    """_check_access_rules: each blocking (check, problems) pair as a failed row naming its problems,
    or a passed row."""
    for check, problems in blocking:
        if problems:
            log.failed(check, "; ".join(problems))
        else:
            log.passed(check)


def _log_loosening_row(log: CheckLog, loosened: list[dict[str, Any]]) -> None:
    """_check_access_rules: the no-loosening row -- advisory, naming each unapproved loosening (or an
    unknown baseline) for the Plan review's admin approval, else passed."""
    if loosened:
        parts = [
            "this repository's verified access rules couldn't be determined" if i["kind"] == "baseline_unknown"
            else f"{i['id'] or i['baseline_id']} ({' '.join(i['key'])}) loosens its verified rule"
            for i in loosened
        ]
        log.advisory(PLAN_NO_LOOSENING_VS_VERIFIED,
                     "; ".join(parts) + " -- the Plan review needs a repository administrator's approval")
    else:
        log.passed(PLAN_NO_LOOSENING_VS_VERIFIED)


async def _check_access_rules(
    provider: SandboxProvider, thread_id: str, stage_key: str, state: Mapping[str, Any] | None,
    content_dict: dict[str, Any], log: CheckLog,
) -> list[str] | None:
    """The plan's access rules (P5, P9, P14, P17, A1, A36): resolves `_draft/access-rules.json`
    against the DB prior, records the six rows and writes `access_rules` / `access_loosenings` /
    `access_baseline` / `access_changes` into the draft. Returns the blocking problems, or None
    when the baseline couldn't be read right now (six infra rows, no key written). Skipped (no key)
    outside the plan stage, with no state, or under posture off; blocked is judged as enforce. The
    stories come from the checkpointed specification, never a repo file (A18)."""
    skip, app_auth = _access_rules_skip(stage_key, state)
    if skip is not None:
        log.skipped(PLAN_ACCESS_RULES_WELLFORMED, skip)
        log.skipped(PLAN_ACCESS_RULES_COVER_STORIES, skip)
        log.skipped(PLAN_ANONYMOUS_WITHIN_ALLOWLIST, skip)
        log.skipped(PLAN_ROLES_IN_CATALOG, skip)
        log.skipped(PLAN_RULE_NOT_BROADER_THAN_STORY, skip)
        log.skipped(PLAN_NO_LOOSENING_VS_VERIFIED, skip)
        return []
    try:
        baseline = await access_baseline(thread_id)
    except access_matrix.BaselineUnavailable as exc:
        for check in _ACCESS_CHECKS:
            log.infra(check, f"{_BASELINE_UNREADABLE}{exc}")
        return None

    doc, wellformed = _read_access_rules_doc(await repo_files.read_repo_file(provider, thread_id, DRAFT_ACCESS_RULES_PATH))
    fold = prior_fold(baseline)
    resolved, resolve_problems, changes = access_rules.resolve_rules(
        fold["rules"], [r.model_dump() for r in doc.rules], doc.retired_rule_ids)
    stories, touched = _spec_stories(state)
    found = access_rules.rule_problems(
        resolved, stories=stories,
        catalog=[r.get("value") for r in app_auth.get("roles") or [] if isinstance(r, dict)],
        auth_mode=str(app_auth.get("auth_mode")), anonymous_routes=list(app_auth.get("anonymous_routes") or []),
        posture="preserve" if app_auth.get("posture") == "preserve" else "enforce",
        touched_story_ids=touched, prior=fold["rules"],
    )
    wellformed += resolve_problems + found[PLAN_ACCESS_RULES_WELLFORMED.id]
    uncovered = [
        f"story {sid} changes in this ticket and has a route, but no access rule cites it -- add a rule for each "
        f'of its routes with "story_ids": ["{sid}"]'
        for sid in access_rules.uncovered_stories(resolved, touched, stories)
    ]
    blocking = (
        (PLAN_ACCESS_RULES_WELLFORMED, wellformed), (PLAN_ACCESS_RULES_COVER_STORIES, uncovered),
        (PLAN_ANONYMOUS_WITHIN_ALLOWLIST, found[PLAN_ANONYMOUS_WITHIN_ALLOWLIST.id]),
        (PLAN_ROLES_IN_CATALOG, found[PLAN_ROLES_IN_CATALOG.id]),
        (PLAN_RULE_NOT_BROADER_THAN_STORY, found[PLAN_RULE_NOT_BROADER_THAN_STORY.id]),
    )
    _log_blocking_rows(log, blocking)

    loosened = _unapproved_loosenings(baseline, resolved)
    _log_loosening_row(log, loosened)

    _write_access_keys(content_dict, resolved=resolved, loosened=loosened, baseline=baseline, fold=fold, changes=changes)
    return [p for _, problems in blocking for p in problems]


async def _read_spec_scope(provider: SandboxProvider, thread_id: str) -> tuple[set[str], dict[str, Any], set[str]]:
    """Provenance first: pure checks against the ledger, cheaper than any render, and a plan whose
    steps aren't linked to this ticket's criteria is wrong regardless of its diagrams. The spec
    read falls back to an empty own-set (coverage direction skipped) the same way
    ac_coverage_gate's identical read does -- an infra hiccup must not manufacture a false gap.
    Returns (own_ac_ids, spec_doc, bug_affected_ac_ids)."""
    own_ac_ids: set[str] = set()
    spec_doc: dict[str, Any] = {}
    raw_spec = await repo_files.read_repo_file(
        provider, thread_id, workflow_persistence.SPECIFICATION_APPROVED_PATH
    )
    if raw_spec is not None:
        try:
            spec_doc = json.loads(raw_spec)
            own_ac_ids = spec_ledger.own_ac_ids_from_specification(spec_doc)
        except json.JSONDecodeError:
            pass
    return own_ac_ids, spec_doc, set(spec_doc.get("bug_affected_ac_ids") or [])


async def _read_prior_plan(
    provider: SandboxProvider, thread_id: str,
) -> tuple[dict[str, dict[str, Any]], set[str], set[str], dict[str, str], dict[str, str]]:
    """The last-approved plan's steps, diagram names/sources and wireframe screens/sources.
    Returns (prior_steps_by_id, prior_wireframe_screens, prior_diagram_names,
    prior_diagrams_by_name, prior_wireframes_by_screen)."""
    prior_steps_by_id: dict[str, dict[str, Any]] = {}
    prior_wireframe_screens: set[str] = set()
    prior_diagram_names: set[str] = set()
    prior_diagrams_by_name: dict[str, str] = {}
    prior_wireframes_by_screen: dict[str, str] = {}
    raw_prior_plan = await repo_files.read_repo_file(provider, thread_id, workflow_persistence.PLAN_APPROVED_PATH)
    if raw_prior_plan is not None:
        try:
            prior_plan_doc = json.loads(raw_prior_plan)
        except json.JSONDecodeError:
            prior_plan_doc = {}
        prior_steps_by_id = {
            s.get("id"): s for s in (prior_plan_doc.get("plan_steps") or []) if s.get("id")
        }
        for d in _presence_values(prior_plan_doc.get("diagrams")):
            if d.get("name"):
                prior_diagram_names.add(d["name"])
                prior_diagrams_by_name[d["name"]] = d.get("mermaid_source", "")
        for wf in _presence_values(prior_plan_doc.get("wireframes")):
            if wf.get("screen"):
                prior_wireframe_screens.add(wf["screen"])
                prior_wireframes_by_screen[wf["screen"]] = wf.get("html_source", "")
    return prior_steps_by_id, prior_wireframe_screens, prior_diagram_names, prior_diagrams_by_name, prior_wireframes_by_screen


def _visual_pre_checks(
    log: CheckLog, manifest: dict[str, Any], ledger_entries: list[dict[str, Any]], *, review_applies: bool,
    audit_skip_reason: str, prior_diagram_names: set[str], prior_wireframe_screens: set[str], run_id: str,
    bug_affected_ac_ids: set[str], content_dict: dict[str, Any],
) -> list[str]:
    """Dangling visual retirements, then the stale-visual-review check. diagrams_reviewed/
    wireframes_reviewed exist only on PlanAuditResponse: with no audit this lap (yolo/draft_verify
    skip it; brownfield-plan has no audit role) nothing could ever report them, so the check is
    unsatisfiable rather than failed -- skipped, same as PLAN_AUDIT_FULL_READ."""
    wireframe_refs = manifest["wireframes"]
    diagram_refs = manifest["diagrams"]
    pre_check_problems = check_dangling_visual_retirement(
        wireframe_refs, diagram_refs, ledger_entries,
        set(manifest["retired_wireframe_screens"]), set(manifest["retired_diagram_names"]),
    )
    if pre_check_problems:
        log.failed(PLAN_VISUAL_RETIREMENT, "; ".join(pre_check_problems))
    else:
        log.passed(PLAN_VISUAL_RETIREMENT)
    stale_problems: list[str] = []
    if review_applies:
        stale_problems = check_stale_visual_review(
            diagram_refs, wireframe_refs, prior_diagram_names, prior_wireframe_screens,
            ledger_entries, run_id, bug_affected_ac_ids,
            content_dict.get("diagrams_reviewed") or [], content_dict.get("wireframes_reviewed") or [],
        )
        if stale_problems:
            log.failed(PLAN_VISUAL_REVIEW_CURRENT, "; ".join(stale_problems))
        else:
            log.passed(PLAN_VISUAL_REVIEW_CURRENT)
    else:
        log.skipped(PLAN_VISUAL_REVIEW_CURRENT, audit_skip_reason)
    return pre_check_problems + stale_problems


async def _read_visual_sources(
    provider: SandboxProvider, thread_id: str, diagram_refs: list[dict[str, Any]], wireframe_refs: list[dict[str, Any]],
) -> tuple[dict[str, str], dict[str, str], list[str]]:
    """Read every diagram/wireframe's real content from its sidecar file -- needed both to
    mechanically verify a claimed "revised" action actually changed the content and to inject the
    full ImplementationPlan-shaped content back into content_dict (Part 2 sect. 2's "critical
    property": the persisted shape stays byte-for-byte identical to today, so downstream code never
    needs to change). Returns (diagram_sources, wireframe_sources, unreadable problems)."""
    unreadable: list[str] = []
    diagram_sources: dict[str, str] = {}
    for d in diagram_refs:
        raw_src = await repo_files.read_repo_file(provider, thread_id, f"{DRAFT_DIAGRAMS_DIR}/{d['name']}.mmd")
        if raw_src is None:
            unreadable.append(f"{DRAFT_DIAGRAMS_DIR}/{d['name']}.mmd could not be read")
            continue
        diagram_sources[d["name"]] = raw_src
    wireframe_sources: dict[str, str] = {}
    for wf in wireframe_refs:
        raw_src = await repo_files.read_repo_file(provider, thread_id, f"{DRAFT_WIREFRAMES_DIR}/{wf['screen']}.html")
        if raw_src is None:
            unreadable.append(f"{DRAFT_WIREFRAMES_DIR}/{wf['screen']}.html could not be read")
            continue
        wireframe_sources[wf["screen"]] = raw_src
    return diagram_sources, wireframe_sources, unreadable


async def _checked_visual_sources(
    provider: SandboxProvider, thread_id: str, log: CheckLog, manifest: dict[str, Any], content_dict: dict[str, Any],
    prior_diagrams_by_name: dict[str, str], prior_wireframes_by_screen: dict[str, str],
) -> tuple[dict[str, str], dict[str, str], list[str]]:
    """The sidecar sources, the readable-files row and the revised-claims row. Returns
    (diagram_sources, wireframe_sources, problems -- the unreadable ones, then the false revisions)."""
    diagram_sources, wireframe_sources, unreadable = await _read_visual_sources(
        provider, thread_id, manifest["diagrams"], manifest["wireframes"],
    )
    if unreadable:
        log.failed(PLAN_VISUAL_FILES_READABLE, "; ".join(unreadable))
    else:
        log.passed(PLAN_VISUAL_FILES_READABLE)
    false_revisions = _false_revisions(
        content_dict, prior_diagrams_by_name, prior_wireframes_by_screen, diagram_sources, wireframe_sources,
    )
    if false_revisions:
        log.failed(PLAN_REVISED_CLAIMS, "; ".join(false_revisions))
    else:
        log.passed(PLAN_REVISED_CLAIMS)
    return diagram_sources, wireframe_sources, unreadable + false_revisions


def _false_revisions(
    content_dict: dict[str, Any], prior_diagrams_by_name: dict[str, str], prior_wireframes_by_screen: dict[str, str],
    diagram_sources: dict[str, str], wireframe_sources: dict[str, str],
) -> list[str]:
    """Mechanical verification of a claimed "revised" action (Part 2 sect. 6 item 4): the file must
    actually differ from the last-approved version -- catches a false "revised" claim, not just
    trusting the label. A diagram/wireframe with no prior version (new this run) is trivially
    "revised" by virtue of not having existed; only checked when a prior exists. Pure."""
    problems: list[str] = []
    for record in content_dict.get("diagrams_reviewed") or []:
        name = record.get("name")
        if record.get("action") == "revised" and name in prior_diagrams_by_name:
            if diagram_sources.get(name, "") == prior_diagrams_by_name[name]:
                problems.append(
                    f"diagram {name!r} claims action='revised' but its mermaid_source is "
                    "byte-identical to the last-approved version -- either actually revise it "
                    "or claim 'confirmed_current' instead"
                )
    for record in content_dict.get("wireframes_reviewed") or []:
        screen = record.get("screen")
        if record.get("action") == "revised" and screen in prior_wireframes_by_screen:
            if wireframe_sources.get(screen, "") == prior_wireframes_by_screen[screen]:
                problems.append(
                    f"wireframe {screen!r} claims action='revised' but its HTML is "
                    "byte-identical to the last-approved version -- either actually revise it "
                    "or claim 'confirmed_current' instead"
                )
    return problems


def _inject_resolved_content(
    content_dict: dict[str, Any], resolved_doc: dict[str, Any], manifest: dict[str, Any], ledger_entries: list[dict[str, Any]],
    run_id: str, diagram_sources: dict[str, str], wireframe_sources: dict[str, str],
) -> None:
    """Inject the file-resolved FULL content back into content_dict, matching today's
    ImplementationPlan shape exactly -- Part 2 sect. 2's "critical property". Before the pre-check
    return, not after: content_dict IS stage["draft"], and an advisory policy (yolo) takes a failed
    verify straight to the human gate -- returning first left the reviewed draft with no
    steps/diagrams/wireframes ("No Plan draft yet")."""
    diagram_refs = manifest["diagrams"]
    wireframe_refs = manifest["wireframes"]
    content_dict["plan_steps"] = resolved_doc["plan_steps"]
    # `changed_this_ticket`: this run first added or really revised the step (its own ledger
    # entry's run ids, never `change`, which follows its criteria -- a step whose tests
    # changed under unchanged criteria reads "unchanged" there). Ticket mode's plan carries every
    # live step of every ticket; the ac-to-tests plan-test rules (prompts and
    # check-ac-residue-stop.mjs) apply to flagged steps only. After the steps.json write-back
    # (_load_and_sync_plan_steps), so the next ticket's seed never carries it; before the
    # pre-check return, so an advisory (yolo) failure's approved plan carries it too.
    step_entries = {e.get("id"): e for e in ledger_entries if e.get("kind") == "plan_step"}
    for step in content_dict["plan_steps"]:
        entry = step_entries.get(step.get("id")) or {}
        step["changed_this_ticket"] = run_id in (entry.get("first_seen_run_id"), entry.get("last_revised_run_id"))
    content_dict["scaffold_provided_criteria"] = resolved_doc["scaffold_provided_criteria"]
    content_dict["diagrams"] = {
        "status": "present" if diagram_refs else "absent",
        "values": [
            {"name": d["name"], "kind": d["kind"], "ac_ids": d.get("ac_ids") or [], "mermaid_source": diagram_sources.get(d["name"], "")}
            for d in diagram_refs
        ],
        "reason": "" if diagram_refs else "No diagrams in this plan.",
    }
    content_dict["wireframes"] = {
        "status": "present" if wireframe_refs else "absent",
        "values": [
            {"screen": wf["screen"], "ac_ids": wf.get("ac_ids") or [], "html_source": wireframe_sources.get(wf["screen"], "")}
            for wf in wireframe_refs
        ],
        "reason": "" if wireframe_refs else "No user-interface work in this plan.",
    }
    content_dict["retired_wireframe_screens"] = manifest["retired_wireframe_screens"]
    content_dict["retired_diagram_names"] = manifest["retired_diagram_names"]


def _ui_related_ac_ids(spec_doc: dict[str, Any]) -> set[Any]:
    """Every LIVE (not deferred, not retired -- retired entries are absent from spec_doc's own
    user_stories entirely; a deferred one stays present with deferred=true) ui_related criterion,
    straight from the approved Specification. A criterion inside a deferred STORY is deferred even
    if its own `deferred` field was left at the schema default (schemas.py's own "automatically"
    cascade note), so both levels are checked. Pure."""
    return {
        ac.get("id")
        for story in (spec_doc.get("user_stories") or [])
        if not story.get("deferred")
        for ac in (story.get("acceptance_criteria") or [])
        if ac.get("ui_related") and not ac.get("deferred")
    }


def _scaffold_provided_problems(
    provided_ids: list[str], ledger_entries: list[dict[str, Any]], own_ac_ids: set[str],
) -> list[str]:
    """scaffold_provided_criteria: cited, live, and never every criterion this ticket still owes. Pure."""
    scaffold_problems = check_ac_id_citation(
        "scaffold_provided_criteria", provided_ids, ledger_entries, require_live=False
    )
    if provided_ids and not scaffold_problems:
        ledger_by_id = {e.get("id"): e for e in ledger_entries}
        non_live = [i for i in provided_ids if ledger_by_id[i].get("status") not in _LIVE_STATUSES]
        if non_live:
            scaffold_problems.append(
                f"scaffold_provided_criteria: cites {', '.join(non_live)}, which "
                f"{'is' if len(non_live) == 1 else 'are'} retired or deferred -- remove it from "
                "scaffold_provided_criteria"
            )
        # Listing every criterion this ticket still owes leaves the pre-coding red gate nothing
        # that must fail -- it could never pass.
        owed = set(spec_ledger.eligible_ac_ids(ledger_entries, own_ac_ids))
        if not non_live and owed and owed <= set(provided_ids):
            scaffold_problems.append(
                "scaffold_provided_criteria lists every criterion this ticket still owes "
                f"({', '.join(sorted(owed))}) -- at least one criterion must need feature code, "
                "or the pre-coding red gate can never pass"
            )
    return scaffold_problems


def _log_linkage_rows(
    log: CheckLog, *, step_linkage_problems: list[str], provided_ids: list[str], scaffold_problems: list[str],
    wireframes: list[dict[str, Any]], wireframe_ac_id_problems: list[str], wireframe_uncited: list[str],
    ui_coverage_problems: list[str], step_coverage_problems: list[str],
) -> None:
    """The linkage rows, in the gate screen's order."""
    if step_linkage_problems:
        log.failed(PLAN_STEP_LINKAGE, "; ".join(step_linkage_problems))
    else:
        log.passed(PLAN_STEP_LINKAGE)
    if not provided_ids:
        log.skipped(PLAN_SCAFFOLD_PROVIDED, "the plan marks no criteria as provided by the scaffold")
    else:
        if scaffold_problems:
            log.failed(PLAN_SCAFFOLD_PROVIDED, "; ".join(scaffold_problems))
        else:
            log.passed(PLAN_SCAFFOLD_PROVIDED)
    if not wireframes:
        log.skipped(PLAN_WIREFRAME_AC_IDS, "no wireframes in this plan")
        log.skipped(PLAN_WIREFRAME_HAS_AC_IDS, "no wireframes in this plan")
    else:
        if wireframe_ac_id_problems:
            log.failed(PLAN_WIREFRAME_AC_IDS, "; ".join(wireframe_ac_id_problems))
        else:
            log.passed(PLAN_WIREFRAME_AC_IDS)
        if wireframe_uncited:
            log.failed(PLAN_WIREFRAME_HAS_AC_IDS, "; ".join(wireframe_uncited))
        else:
            log.passed(PLAN_WIREFRAME_HAS_AC_IDS)
    if ui_coverage_problems:
        log.failed(PLAN_UI_WIREFRAME_COVERAGE, "; ".join(ui_coverage_problems))
    else:
        log.passed(PLAN_UI_WIREFRAME_COVERAGE)
    if step_coverage_problems:
        log.failed(PLAN_STEP_WIREFRAME_COVERAGE, "; ".join(step_coverage_problems))
    else:
        log.passed(PLAN_STEP_WIREFRAME_COVERAGE)


def _linkage_problems(
    log: CheckLog, content_dict: dict[str, Any], spec_doc: dict[str, Any], ledger_entries: list[dict[str, Any]],
    own_ac_ids: set[str], prior_steps_by_id: dict[str, dict[str, Any]], run_id: str, wireframes: list[dict[str, Any]],
) -> list[str]:
    """Aggregated, not early-returned (2026-09-07 audit): these checks cover independent aspects of
    the same content -- ledger/AC linkage, per-wireframe HTML validity, and (both directions)
    AC/PlanStep<->wireframe coverage -- with no ordering dependency between them, so union them into
    one lap's feedback instead of reporting only whichever hit first."""
    plan_steps = content_dict.get("plan_steps") or []
    step_linkage_problems = check_plan_linkage(
        plan_steps, ledger_entries, own_ac_ids, prior_steps_by_id, run_id=run_id
    )
    wireframe_ac_id_problems = check_wireframe_ac_ids(wireframes, ledger_entries)
    wireframe_uncited = check_wireframe_has_ac_ids(wireframes)
    ui_coverage_problems = check_ui_wireframe_coverage(_ui_related_ac_ids(spec_doc), wireframes)
    step_coverage_problems = check_plan_step_wireframe_coverage(plan_steps, wireframes)
    provided_ids = [e["ac_id"] for e in content_dict["scaffold_provided_criteria"]]
    scaffold_problems = _scaffold_provided_problems(provided_ids, ledger_entries, own_ac_ids)
    _log_linkage_rows(
        log, step_linkage_problems=step_linkage_problems, provided_ids=provided_ids, scaffold_problems=scaffold_problems,
        wireframes=wireframes, wireframe_ac_id_problems=wireframe_ac_id_problems, wireframe_uncited=wireframe_uncited,
        ui_coverage_problems=ui_coverage_problems, step_coverage_problems=step_coverage_problems,
    )
    return (
        step_linkage_problems + scaffold_problems + wireframe_ac_id_problems + wireframe_uncited
        + ui_coverage_problems + step_coverage_problems
    )


def _stamp_step_changes(content_dict: dict[str, Any], spec_doc: dict[str, Any]) -> None:
    """Scope-lifecycle stamps for the Plan review UI (user requirement 2026-08-31, mirroring the
    spec view's badges): each step inherits the strongest change classification of the criteria it
    fulfils, straight from the approved Specification's own per-AC `change` stamps -- so a reviewer
    sees which steps exist because of NEW scope, an UPDATE, or a promotion ("activated"), and
    removal steps are recognizable by their removes_ids. Deterministic, stamped in place (this
    verify's established contract). Unconditional: harmless on a failing lap (the envelope this
    feeds is only ever built on a PASS, graph.py's make_verify_node)."""
    ac_change_by_id = {
        ac.get("id"): ac.get("change")
        for story in (spec_doc.get("user_stories") or [])
        for ac in (story.get("acceptance_criteria") or [])
    }
    # (Each step's `changed_this_ticket` was stamped where the resolved steps were injected.)
    for step in content_dict.get("plan_steps") or []:
        step["change"] = _step_change({ac_change_by_id.get(i) for i in (step.get("ac_ids") or [])})


def _wireframe_html_errors(log: CheckLog, wireframes: list[dict[str, Any]]) -> list[str]:
    """Each wireframe's own HTML validity, as the PLAN_WIREFRAME_HTML row."""
    wireframe_errors = [
        err for wf in wireframes if (err := check_wireframe(wf.get("screen") or "", wf.get("html_source") or "")) is not None
    ]
    if not wireframes:
        log.skipped(PLAN_WIREFRAME_HTML, "no wireframes in this plan")
    else:
        if wireframe_errors:
            log.failed(PLAN_WIREFRAME_HTML, "; ".join(wireframe_errors))
        else:
            log.passed(PLAN_WIREFRAME_HTML)
    return wireframe_errors


def _wireframe_testid_problems(
    log: CheckLog, stage_key: str, wireframes: list[dict[str, Any]], ledger_entries: list[dict[str, Any]],
    run_id: str, bug_affected_ac_ids: set[str],
) -> tuple[list[str], list[str]]:
    """A changed screen's wireframe names its elements (data-testid): the code stage must render each
    one (code.wireframe_testids). Touched = touched_ac_ids, shared with that check and both Stop
    hooks (a brownfield baseline delivered this run is not touched). The baseline pass draws screens
    that already exist -- nothing new for the code stage to render. Returns (testid_problems, the
    problems that are structural -- the failed row's)."""
    testid_required = required_testids(wireframes, touched_ac_ids(ledger_entries, run_id, bug_affected_ac_ids))
    testid_problems = check_wireframe_testids(testid_required) if stage_key == "plan" else []
    if stage_key != "plan":
        log.skipped(PLAN_WIREFRAME_TESTIDS, "the baseline pass draws the screens that already exist")
    elif not testid_required:
        log.skipped(PLAN_WIREFRAME_TESTIDS, "no wireframe cites a criterion this ticket touches")
    elif testid_problems:
        log.failed(PLAN_WIREFRAME_TESTIDS, "; ".join(testid_problems))
        return testid_problems, testid_problems
    else:
        log.passed(PLAN_WIREFRAME_TESTIDS, f"{len(testid_required)} wireframe(s) name their elements")
    return testid_problems, []


async def _persist_wireframes(provider: SandboxProvider, thread_id: str, wireframes: list[dict[str, Any]]) -> None:
    """Write each (individually valid) wireframe to the sandbox and stamp a rendered-preview link
    onto each entry. In-place mutation of content_dict is this verify's established contract (it
    already rewrites ids/fields before the gate), so the link lands in approved_content and plan.md.
    Repo/branch come from the session row -- the only place they are durably known; unavailable (DB
    down, no row) means plan.md keeps just the relative link, never a broken absolute one."""
    for wf in wireframes:
        await repo_files.write_repo_file(provider, thread_id, f"{WIREFRAMES_DIR}/{wf['screen']}.html", wf["html_source"])
    try:
        from .. import session_store

        row = await session_store.get_session(thread_id)
    except Exception:  # noqa: BLE001 -- cosmetic link, never a gate failure
        row = None
    if row and row.get("owner") and row.get("repo") and row.get("work_branch"):
        for wf in wireframes:
            wf["preview_url"] = wireframe_preview_url(row["owner"], row["repo"], row["work_branch"], wf["screen"])


async def _render_diagrams(
    provider: SandboxProvider, thread_id: str, log: CheckLog, diagrams: list[dict[str, Any]],
) -> tuple[list[Any], list[Any], list[Any]]:
    """Diagrams and wireframes are independent artifacts (2026-09-07 audit, confirmed by reading
    _render_one: it only ever touches diagram["name"]/["mermaid_source"], nothing wireframe-related)
    -- render regardless of any structural problem, so a broken wireframe and a failing diagram can
    both be reported in the same lap instead of costing two. Returns (outcomes, failures, infra_failures)."""
    outcomes = [await _render_one(provider, thread_id, diagram) for diagram in diagrams] if diagrams else []
    failures = [o for o in outcomes if not o.ok]
    infra_failures = [o for o in failures if o.is_infra_failure]
    if not diagrams:
        log.skipped(PLAN_MERMAID_RENDER, "no diagrams in this plan")
    elif infra_failures:
        # The stage fails either way (report["infra_failure"] = True, not report["infra_error"]),
        # but the syntax was never actually checked -- an infra row, not a content failure.
        log.infra(
            PLAN_MERMAID_RENDER,
            f"renderer (mermaid-cli/Chromium) failed for {', '.join(o.name for o in infra_failures)}: "
            f"{infra_failures[0].stderr_tail}",
        )
    elif failures:
        log.failed(PLAN_MERMAID_RENDER, "; ".join(f"{o.name}: {_mermaid_error_summary(o.stderr_tail)}" for o in failures))
    else:
        log.passed(PLAN_MERMAID_RENDER)
    return outcomes, failures, infra_failures


def _plan_failure(
    *, structural_problems: list[str], failures: list[Any], infra_failures: list[Any], linkage_problems: list[str],
    access_report: dict[str, Any], wireframe_errors: list[str], testid_problems: list[str],
) -> tuple[str, dict[str, Any]]:
    """The failed verdict's feedback and report. Pure."""
    feedback_parts = list(structural_problems)
    if failures:
        if infra_failures:
            # Distinct from a real syntax problem -- the draft node retrying with "fix your
            # Mermaid syntax" feedback would be nonsensical here since the syntax was never
            # actually checked.
            feedback_parts.append(
                f"Diagram rendering infrastructure failure (mermaid-cli/Chromium), not a diagram syntax "
                f"problem -- affected: {[o.name for o in infra_failures]}. First error: "
                f"{infra_failures[0].stderr_tail}"
            )
        else:
            feedback_parts.append(
                "; ".join(f"{o.name}: {_mermaid_error_summary(o.stderr_tail)}" for o in failures)
            )
    report: dict[str, Any] = {}
    if linkage_problems:
        report["plan_linkage_failed"] = linkage_problems
    report.update(access_report)
    if wireframe_errors:
        report["wireframes_failed"] = wireframe_errors
    if testid_problems:
        report["wireframe_testids_failed"] = testid_problems
    if failures:
        report["failed"] = [o.name for o in failures]
        report["infra_failure"] = bool(infra_failures)
    return "\n\n".join(feedback_parts), report


async def _write_scope_check(
    provider: SandboxProvider, thread_id: str, baseline_commit: str | None, run_id: str, log: CheckLog,
) -> Any:
    """File-based-editing plan, Part 2 sect. 1: commit the whole scratch dir on EVERY invocation,
    pass or fail -- unlike specification's single sketchpad file (which already rides along in every
    git_ops.commit_ai_dev_workflow call), _draft/ is new scratch with no existing commit path, and
    losing it to a mid-run container swap would be a real regression versus today's
    durably-persisted stage["draft"]. Then Part 2 sect. 7: the write-scope guard -- plan previously
    had zero write tools, so this is a genuinely new risk (a plan-stage edit accidentally touching
    spec_ledger.json, approved specs, or real application source). Same mechanism ac-to-tests
    already uses, a different allowlist. Returns the write-scope outcome."""
    await git_ops.commit_paths(provider, thread_id, [DRAFT_DIR], "ai-dev-workflow: plan draft scratch")
    write_scope = await write_scope_gate.check_write_scope(
        provider, thread_id, baseline_commit, run_id,
        is_in_scope=write_scope_gate.is_plan_scratch_path,
        is_pipeline_owned=write_scope_gate.is_plan_pipeline_owned,
    )
    if write_scope.passed:
        log.passed(PLAN_WRITE_SCOPE)
    else:
        log.failed(PLAN_WRITE_SCOPE, f"outside write scope: {'; '.join(write_scope.violating_paths)}")
    return write_scope


def _baseline_error(log: CheckLog) -> str:
    """Why the access baseline couldn't be read: the last recorded row's detail, without the
    baseline-unreadable prefix."""
    return (log.results()[-1].detail or "").removeprefix(_BASELINE_UNREADABLE)


def _audit_scope(has_audit_role: bool, audit_ran_this_lap: bool) -> tuple[str, bool]:
    """verify_plan_diagrams: why the full-read review would be skipped (no audit role, or audit did
    not run this lap), and whether it applies this lap (both hold)."""
    audit_skip_reason = "no audit role for this stage" if not has_audit_role else "audit did not run this lap"
    return audit_skip_reason, has_audit_role and audit_ran_this_lap


def _log_manifest_row(log: CheckLog, manifest_problems: list[str]) -> None:
    """The manifest.json row: failed naming every problem, else passed."""
    if manifest_problems:
        log.failed(PLAN_MANIFEST_JSON, "; ".join(manifest_problems))
    else:
        log.passed(PLAN_MANIFEST_JSON)


async def _persist_valid_wireframes(
    provider: SandboxProvider, thread_id: str, wireframes: list[dict[str, Any]], wireframe_errors: list[str],
) -> None:
    """Writes the wireframes to the sandbox only when there are some and none has an HTML error."""
    if wireframes and not wireframe_errors:
        await _persist_wireframes(provider, thread_id, wireframes)


async def _plan_pass(
    provider: SandboxProvider, thread_id: str, diagrams: list[dict[str, Any]], wireframes: list[dict[str, Any]],
    outcomes: Any, rows: Callable[[], list[dict[str, Any]]],
) -> "VerificationResult":
    """verify_plan_diagrams' passing verdict: nothing to validate when the draft has no diagrams or
    wireframes; else the rendered diagram and wireframe dirs are committed and both are counted."""
    from ..graph import VerificationResult  # local import: graph.py imports this module

    if not diagrams and not wireframes:
        return VerificationResult(
            passed=True, feedback="No diagrams or wireframes in this draft -- nothing to validate.", report={},
            checks=rows(),
        )

    commit_dirs = ([DIAGRAMS_DIR] if diagrams else []) + ([WIREFRAMES_DIR] if wireframes else [])
    await git_ops.commit_paths(provider, thread_id, commit_dirs, "ai-dev-workflow: render plan diagrams + wireframes")
    return VerificationResult(
        passed=True,
        feedback=f"All {len(diagrams)} diagram(s) rendered and {len(wireframes)} wireframe(s) validated.",
        report={"rendered": [o.name for o in outcomes], "wireframes": [wf["screen"] for wf in wireframes]},
        checks=rows(),
    )


def make_verify_plan_diagrams(
    stage_key: str = "plan", has_audit_role: bool = True
) -> Callable[[str, dict[str, Any], str, str | None, SandboxProvider, str, int, bool], Any]:
    """Factory, not a bare function (file-based-editing plan, Part 6 audit fix): Part 6's
    brownfield plan-pass reuses this exact verification logic under a DIFFERENT stage-key (not the
    real "plan" key, so the graph's own linear stage-chain doesn't misroute -- see graph.py's
    brownfield wiring) and with no audit role at all. A bare module-level function had no way to
    know which stage-key/audit-role it was running for -- StageSpec.deterministic_verify's own
    calling convention (make_verify_node) never passes the stage key through, so hardcoding
    "plan"/"audit" inline (as this function originally did) would look up the WRONG session, or
    the right session under the wrong provider policy, for any caller besides the real plan stage.

    `verify_plan_diagrams` below is `make_verify_plan_diagrams("plan")` -- the real plan
    StageSpec's own `deterministic_verify`, unchanged from every existing caller's perspective.
    """

    async def verify_plan_diagrams(
        thread_id: str, content_dict: dict[str, Any], run_id: str, baseline_commit: str | None,
        provider: SandboxProvider, chat_provider: str, lap: int = 0, audit_ran_this_lap: bool = True,
        *, log: CheckLog | None = None, state: Mapping[str, Any] | None = None,
    ) -> "VerificationResult":
        """The plan stage's deterministic verify, for this factory's stage key and audit role: steps.json and
        manifest.json shapes, diagrams rendered, wireframes, write scope and the access rules, each recorded on
        the check log; the resolved plan is injected into the draft even when a pre-check fails."""
        from ..graph import VerificationResult  # local import: graph.py imports this module

        if log is None:
            log = CheckLog(f"{stage_key}_verify", VERIFY_CHECKS)

        def _rows() -> list[dict[str, Any]]:
            """The check rows recorded so far."""
            return [r.to_dict() for r in log.results()]

        if not content_dict:
            # Reachable via the clarification-cycle safety cap: auto_approve_node promotes whatever
            # the last draft attempt produced straight to "approved" content, and a draft that never
            # got past a (headless-disallowed) clarifying-question response can leave that empty/None.
            # A crash here would kill the whole run; report it through the normal retry/escalate path
            # instead, same as any other failed verification.
            log.failed(PLAN_CONTENT_NONEMPTY, "plan content is empty")
            return VerificationResult(
                passed=False,
                feedback="Plan content is empty -- the draft never produced a real plan (safety-cap auto-approve after repeated clarification attempts). Draft a complete plan with no clarifying questions.",
                report={"plan_content": "empty"},
                checks=_rows(),
            )
        log.passed(PLAN_CONTENT_NONEMPTY)

        write_scope = await _write_scope_check(provider, thread_id, baseline_commit, run_id, log)

        # Auth Phase 2 (A4, A45): the access rules, right after the commit and the revert, before
        # any other return -- so their keys reach the Plan gate whatever else fails, and an infra
        # return here never precedes the commit or the revert.
        access_problems = await _check_access_rules(provider, thread_id, stage_key, state, content_dict, log)
        if access_problems is None:
            error = _baseline_error(log)
            return VerificationResult(
                passed=False,
                feedback=(
                    f"This repository's verified access rules couldn't be read right now ({error}). This is a "
                    "platform problem, not a plan problem -- nothing in the plan needs to change; the check is retried."
                ),
                report={"infra_error": "access_baseline_unavailable", "detail": error},
                checks=_rows(),
            )
        access_report: dict[str, Any] = {"access_rules_failed": access_problems} if access_problems else {}
        if not write_scope.passed:
            return VerificationResult(
                passed=False,
                feedback="\n\n".join([
                    "These files are outside plan's write scope and could not be auto-reverted: "
                    f"{write_scope.violating_paths}. Only .ai-dev-workflow/plan/_draft/** may be "
                    "created or modified here.",
                    *access_problems,
                ]),
                report={"violating_paths": write_scope.violating_paths, "changed_paths": write_scope.changed_paths,
                        **access_report},
                checks=_rows(),
            )

        own_ac_ids, spec_doc, bug_affected_ac_ids = await _read_spec_scope(provider, thread_id)
        (prior_steps_by_id, prior_wireframe_screens, prior_diagram_names, prior_diagrams_by_name,
         prior_wireframes_by_screen) = await _read_prior_plan(provider, thread_id)

        # File-based-editing plan, Part 2 sect. 5/6: load+sync steps.json and manifest.json BEFORE
        # check_plan_linkage runs -- a new, earlier check, not a replacement (everything below this
        # point that already existed is unchanged).
        # `audit_ran_this_lap=False` (the session's code_gen_mode skipped audit this lap, e.g.
        # draft_verify) takes the exact has_audit_role=False path: no audit session exists to read,
        # so a missing transcript is expected, not an infra fault (fail-open, fully_reviewed=None).
        audit_skip_reason, audit_this_lap = _audit_scope(has_audit_role, audit_ran_this_lap)
        resolved_doc, step_problems, ledger_entries, step_infra_error = await _load_and_sync_plan_steps(
            provider, thread_id, run_id, stage_key, chat_provider, audit_this_lap, lap,
            log=log, audit_skip_reason=audit_skip_reason,
        )
        if step_infra_error is not None:
            # Platform could not evaluate a check (see _load_and_sync_plan_steps): infra verdict,
            # same routing make_verify_node gives ac_coverage_gate's missing-artifact case.
            return VerificationResult(
                passed=False,
                feedback="\n\n".join(step_problems),
                report={"infra_error": step_infra_error, "step_problems": step_problems},
                checks=_rows(),
            )
        manifest, manifest_problems = await _load_and_check_manifest(provider, thread_id)
        _log_manifest_row(log, manifest_problems)
        if step_problems or manifest_problems:
            return VerificationResult(
                passed=False,
                feedback="\n\n".join(step_problems + manifest_problems + access_problems),
                report={"step_problems": step_problems, "manifest_problems": manifest_problems, **access_report},
                checks=_rows(),
            )
        assert resolved_doc is not None and manifest is not None  # guaranteed by the empty-problems check above

        pre_check_problems = _visual_pre_checks(
            log, manifest, ledger_entries, review_applies=audit_this_lap,
            audit_skip_reason=audit_skip_reason, prior_diagram_names=prior_diagram_names,
            prior_wireframe_screens=prior_wireframe_screens, run_id=run_id, bug_affected_ac_ids=bug_affected_ac_ids,
            content_dict=content_dict,
        )
        diagram_sources, wireframe_sources, source_problems = await _checked_visual_sources(
            provider, thread_id, log, manifest, content_dict, prior_diagrams_by_name, prior_wireframes_by_screen,
        )
        pre_check_problems += source_problems

        _inject_resolved_content(content_dict, resolved_doc, manifest, ledger_entries, run_id, diagram_sources, wireframe_sources)

        if pre_check_problems:
            return VerificationResult(
                passed=False, feedback="\n\n".join(pre_check_problems + access_problems),
                report={"pre_check_problems": pre_check_problems, **access_report}, checks=_rows(),
            )

        # wireframes is WireframePresence-shaped (schemas.py, Task 10): `{"status", "values", "reason"}`
        # rather than a bare list -- extract its values once, reused by every check below.
        wireframes = _presence_values(content_dict.get("wireframes"))
        linkage_problems = _linkage_problems(
            log, content_dict, spec_doc, ledger_entries, own_ac_ids, prior_steps_by_id, run_id, wireframes,
        )
        _stamp_step_changes(content_dict, spec_doc)

        # diagrams is DiagramPresence-shaped (schemas.py, Task 10) -- same extraction as wireframes
        # above (already computed; re-used here, not re-fetched from content_dict).
        diagrams = _presence_values(content_dict.get("diagrams"))

        structural_problems = [*linkage_problems, *access_problems]
        wireframe_errors = _wireframe_html_errors(log, wireframes)
        structural_problems.extend(wireframe_errors)
        testid_problems, structural_testid = _wireframe_testid_problems(
            log, stage_key, wireframes, ledger_entries, run_id, bug_affected_ac_ids,
        )
        structural_problems.extend(structural_testid)

        # Wireframes are only written to the sandbox once individually valid (unchanged invariant --
        # there is deliberately no count cap) -- gated on wireframe_errors specifically, not on
        # linkage problems elsewhere in the same content, since a bad AC citation has nothing to do
        # with whether a given wireframe's own HTML is safe to persist.
        await _persist_valid_wireframes(provider, thread_id, wireframes, wireframe_errors)

        outcomes, failures, infra_failures = await _render_diagrams(provider, thread_id, log, diagrams)

        if structural_problems or failures:
            feedback, report = _plan_failure(
                structural_problems=structural_problems, failures=failures, infra_failures=infra_failures,
                linkage_problems=linkage_problems, access_report=access_report, wireframe_errors=wireframe_errors,
                testid_problems=testid_problems,
            )
            return VerificationResult(passed=False, feedback=feedback, report=report, checks=_rows())

        return await _plan_pass(provider, thread_id, diagrams, wireframes, outcomes, _rows)

    return verify_plan_diagrams


# The real plan StageSpec's own `deterministic_verify` -- unchanged reference for every existing
# caller (graph.py, self-checks below). Part 6's brownfield plan-pass calls
# make_verify_plan_diagrams("brownfield-plan", has_audit_role=False) instead.
verify_plan_diagrams = make_verify_plan_diagrams("plan")


if __name__ == "__main__":
    _demo()
