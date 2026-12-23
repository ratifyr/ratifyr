"""The pipeline as the frontend should render it: tabs, the stages under each, every stage's gate
(checks + per-mode policy), run order, the code-gen modes, rebuild placements and legacy labels.

Served mode-independent by `GET /pipeline` (sessions_api.py) so the UI renders it instead of
hardcoding stage keys. Stage labels/descriptions/gates are read off graph.py's StageSpecs -- this
module only adds the layout (which tab shows which stage) and the few UI facts that have no
StageSpec of their own.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from . import graph
from .gates.checks import CODE_GEN_MODES, WRAPPER_CHECKS, Check


@dataclass(frozen=True)
class TabSpec:
    """One tab of the run screen: its id, view and label, the stages it shows, and when it opens or takes focus."""
    id: str
    view: str
    label: str
    stage_keys: tuple[str, ...]
    enable_after: tuple[str, ...] = ()  # stage keys that must be approved before the tab opens
    enable_state_keys: tuple[str, ...] = ()  # top-level state keys whose presence opens the tab
    # A human-reviewed draft: the tab opens once a draft is ready for review (or current_stage has
    # moved past its last stage), not merely while drafting (gate_view._tab_enabled).
    enable_on_review: bool = False
    # "<stage_key>:<status>" transitions that auto-focus this tab (AppShell's old RULES table).
    focus_on: tuple[str, ...] = ()

    def describe(self, stages: dict[str, dict[str, Any]]) -> dict[str, Any]:
        """The tab as the frontend renders it, with each of its stages' descriptions taken from the given map."""
        return {
            "id": self.id, "view": self.view, "label": self.label, "enable_after": list(self.enable_after),
            "focus_on": list(self.focus_on), "stages": [stages[k] for k in self.stage_keys],
        }


# Stage keys with no StageSpec (deterministic record nodes) that still show up in a tab.
_PLAIN_STAGES: dict[str, tuple[str, str]] = {
    "raw-requirements": ("Requirements", "The requirements text exactly as submitted."),
}


@dataclass(frozen=True)
class Pipeline:
    """The whole pipeline layout: tabs, run order, code-gen modes, rebuild placements, failure-stage and legacy
    label maps, wrapper checks and the StageSpecs they read from."""
    tabs: tuple[TabSpec, ...]
    order: tuple[str, ...]
    modes: tuple[dict[str, Any], ...]
    rebuild_placements: tuple[dict[str, str], ...]
    failure_stage_map: dict[str, str]
    legacy_labels: dict[str, str]
    wrapper_checks: tuple[Check, ...]
    stages: tuple[graph.StageSpec, ...] = field(default_factory=lambda: tuple(graph._ALL_STAGE_SPECS))

    def stage(self, key: str) -> graph.StageSpec | None:
        """The StageSpec with this key, or None for a key with no StageSpec."""
        return next((s for s in self.stages if s.key == key), None)

    def label(self, key: str) -> str:
        """A stage key's display label (plain and legacy keys too); the key itself when unknown."""
        spec = self.stage(key)
        if spec is not None:
            return spec.label
        return _PLAIN_STAGES[key][0] if key in _PLAIN_STAGES else self.legacy_labels.get(key, key)

    def stopped_at(self, failure_stage: str | None, current_stage: str | None) -> str | None:
        """Where a failed run stopped, in words. The recorded failure_stage, never current_stage
        while there is one: the crash-report pass that runs after most failures pushes
        current_stage to metrics-exit, so "stopped at Metrics & Exit" named the wrong stage. A check
        or cluster that runs right after a real stage (a rebuild placement, e2e, ...) is named by
        the stage it follows. current_stage only when nothing more specific was recorded (a run
        that finished with a verdict records "exit")."""
        if failure_stage in self.failure_stage_map:
            after = self.label(self.failure_stage_map[failure_stage])
            name = next((p["label"] for p in self.rebuild_placements if p["rebuild_key"] == failure_stage), None)
            return f"{name} (after {after})" if name else f"the step after {after}"
        if failure_stage and failure_stage in self.order:
            return self.label(failure_stage)
        return self.label(current_stage) if current_stage else None

    def failure_gate(self, failure_stage: str | None) -> dict[str, str] | None:
        """The gate screen that shows (and recovers) this failure: the gate after the tab holding
        a failed rebuild check's stage, or a failed gated stage's own -- {tab_id, button}. None for
        a failure no gate row records (e2e, a crash before any stage); Overview handles those."""
        after = next((p["after_stage_key"] for p in self.rebuild_placements if p["rebuild_key"] == failure_stage), None)
        spec = self.stage(failure_stage) if failure_stage else None
        key = after or (failure_stage if spec is not None and spec.gate is not None else None)
        tab = next((t for t in self.tabs if key in t.stage_keys), None) if key else None
        return {"tab_id": tab.id, "button": f"Open {tab.label} gate"} if tab else None

    @property
    def verifiers(self) -> dict[str, Callable[..., Any]]:
        """`{"<stage>_verify": fn}` -- derived from each StageSpec's Gate, never hand-written."""
        return {s.gate.id: s.gate.verify for s in self.stages if s.gate is not None}

    def _describe_stage(self, key: str) -> dict[str, Any]:
        """A stage as the frontend renders it: key, label, description and its gate's id, per-mode policy and
        checks (gate None for a stage without one)."""
        spec = self.stage(key)
        if spec is None:
            label, description = _PLAIN_STAGES[key]
            return {"key": key, "label": label, "description": description, "gate": None}
        gate = spec.gate
        return {
            "key": key, "label": spec.label, "description": spec.description,
            "gate": None if gate is None else {
                "id": gate.id,
                "policy": {m: gate.policy_for(m) for m in CODE_GEN_MODES},
                "checks": [c.to_dict() for c in gate.checks],
            },
        }

    def describe(self) -> dict[str, Any]:
        """The mode-independent pipeline descriptor GET /pipeline serves: tabs with their stages, run order,
        modes and the mode-picker cards, rebuild placements and the failures a resume retries in place,
        failure-stage map, legacy labels and wrapper checks."""
        stages = {k: self._describe_stage(k) for t in self.tabs for k in t.stage_keys}
        return {
            "tabs": [t.describe(stages) for t in self.tabs],
            "order": list(self.order),
            "modes": [dict(m) for m in self.modes],
            # The new-session popup's (CodeGenModePicker) own cards: a disabled warning card, then
            # the real modes with popup-only label overrides. Copy only -- `modes` above (Insights
            # filter, gate screens, every wire value) is untouched.
            "mode_picker": [
                dict(_MODE_PICKER_WARNING),
                *({**m, "label": _MODE_PICKER_LABELS.get(m["id"], m["label"]), "disabled": False, "tone": None}
                  for m in self.modes),
            ],
            "rebuild_placements": [dict(p) for p in self.rebuild_placements],
            # failure_stage values a plain resume retries IN PLACE: a rebuild placement's escalate
            # resets its own fix_cycle_count and leaves the stage before it approved, so resuming
            # replays that stage (no redraft) and re-runs just this check against the current tree.
            # The recovery panel offers that cheap retry beside the full "redo the stage".
            "retry_in_place_failures": [p["rebuild_key"] for p in self.rebuild_placements],
            "failure_stage_map": dict(self.failure_stage_map),
            "legacy_labels": dict(self.legacy_labels),
            "wrapper_checks": [c.to_dict() for c in self.wrapper_checks],
        }


# Inert, never-selectable first card in the new-session popup: NOT a code-gen mode (no graph,
# gate or provision support, and its id is no CODE_GEN_MODES value -- resolve_code_gen_mode would
# map it to the strictest mode anyway). It only exists to show what running a coding agent with
# zero deterministic checks would mean.
_MODE_PICKER_WARNING: dict[str, Any] = {
    "id": "shoot_me_in_the_foot", "label": "💀 Shoot me in the foot", "default": False,
    "disabled": True, "tone": "danger",
    "blurb": "Draft only — no verification, no hooks. Whatever the model writes goes straight through, unchecked.",
    "speed_cost": "Very risky: a coding agent with no deterministic checks ships its mistakes silently — broken builds, missing tests, invented requirements.",
    "best_for": "Not available. Shown only as a warning — every mode below keeps at least some deterministic checks in place.",
    "badge": {"text": "Very risky · not available", "variant": "destructive"},
}

# Popup-only labels (the backend, every other screen and the wire value keep the mode's own label/id).
_MODE_PICKER_LABELS = {"yolo": "🪂 YOLO (with a parachute)"}


# The real run sequence (build_graph): tech-stack -> manifest_branch -> [brownfield-spec ->
# brownfield-plan] -> app_check_record -> repo_scan_baseline -> raw-requirements -> requirements-prd ->
# STAGES[1:].
_ORDER = ("tech-stack", "brownfield-spec", "brownfield-plan", "raw-requirements", "requirements-prd") + tuple(
    s.key for s in graph.STAGES[1:]
)


def _rebuild_placements() -> tuple[dict[str, str], ...]:
    """One row per post-stage rebuild (the one after ac-to-tests labelled Red Gate) plus the report-fix loop
    after metrics-exit, each with its label and one-line description."""
    out = []
    for after, spec in graph.POST_STAGE_REBUILD.items():
        # ac-to-tests' placement is the TDD-red check, not a plain rebuild.
        red = after == "ac-to-tests"
        out.append({
            "after_stage_key": after,
            "rebuild_key": spec.key,
            "next_stage_key": spec.next_stage_key,
            "label": "Red Gate" if red else "Rebuild",
            # One line on what the row does, shown beside its label on the Overview tab (same role
            # as StageSpec.description for a real stage).
            "description": (
                "Builds the new tests and runs them to confirm they fail before any code is written."
                if red else "Clean build of the app after the stage above; a fix pass runs only if the build breaks."
            ),
        })
    # The report gate's loop (report_gate -> report_fix -> r_report) runs before metrics-exit's
    # draft. Every run event of the loop carries r_report's key, so the Overview shows it on this row.
    out.append({
        "after_stage_key": "metrics-exit",
        "rebuild_key": graph.REBUILD_FOR_REPORT.key,
        "next_stage_key": graph.REBUILD_FOR_REPORT.next_stage_key,
        "label": "Report fix",
        "description": "Fixes what the report's merge-readiness criteria flagged, rebuilds, then measures again.",
    })
    return tuple(out)


_REBUILD_PLACEMENTS = _rebuild_placements()

PIPELINE = Pipeline(
    tabs=(
        TabSpec("tech-stack", "tech-stack", "Tech Stack", ("tech-stack",)),
        # focus_on "tech-stack:approved" only when raw-requirements is still not_started -- that
        # guard stays in the frontend (resumed/delta threads already carry requirements).
        TabSpec("requirements", "requirements", "Requirements", ("raw-requirements", "requirements-prd"),
                enable_after=("tech-stack",), focus_on=("tech-stack:approved",)),
        TabSpec("specification", "specification", "Specification", ("brownfield-spec", "specification"),
                enable_on_review=True, focus_on=("specification:ready_for_review",)),
        TabSpec("plan", "plan", "Plan", ("brownfield-plan", "plan"), enable_on_review=True,
                focus_on=("plan:ready_for_review",)),
        TabSpec("tests", "build", "Tests", ("ac-to-tests",), focus_on=("ac-to-tests:drafting",)),
        TabSpec("code", "build", "Code", ("minimal-code-to-green",)),
        TabSpec("quality", "quality", "Quality", ("remediation", "adversarial-compliance"),
                enable_state_keys=("test_hardening", "metrics_report")),
        TabSpec("report", "report", "Report", ("metrics-exit",), enable_state_keys=("metrics_report",),
                focus_on=("metrics-exit:approved", "exit:approved")),
        TabSpec("overview", "overview", "Overview", ()),
    ),
    order=_ORDER,
    modes=(
        {
            "id": "yolo", "label": "⚡ YOLO", "default": False,
            "blurb": "Draft only — no second-opinion audit, no deterministic check before advancing.",
            "speed_cost": "Instant · 1 LLM call per stage (draft only, pipeline-wide) — the cheapest and fastest option.",
            "best_for": "Best for quick prototypes, throwaway spikes, scratch scripts — anything you'll read and test yourself end-to-end before it matters.",
            "badge": {"text": "Many checks still run while the model drafts; the gates don't re-verify", "variant": "secondary"},
        },
        {
            "id": "draft_verify", "label": "🪵 Draft & Verify", "default": True,
            "blurb": "Draft, plus each stage's own free, deterministic check (ledger sync, diagram validity, test coverage, remediation confirmation, compliance audit, exit readiness) — no second-opinion audit.",
            "speed_cost": "Fast · 1 LLM call per stage, plus each stage's own free check. Only redrafts — costing another LLM call — if a check actually fails.",
            "best_for": "Best for day-to-day work end to end — every stage's own deterministic check still runs, without paying for a second model to review every draft regardless of whether it's needed.",
            "badge": {"text": "Recommended", "variant": "default"},
        },
        {
            "id": "mission_critical", "label": "🛡️ Mission Critical", "default": False,
            "blurb": "Draft, a second-opinion audit, and the same deterministic check/redraft loop as Draft & Verify — at every stage.",
            "speed_cost": "Thorough · 2+ LLM calls per audited stage (draft + audit) — meaningfully more tokens and wall-clock time across the whole run.",
            "best_for": "Best for production-critical work — auth, payments, security-sensitive code, complex refactors of core systems, anything you won't hand-review line by line yourself, end to end.",
            "badge": None,
        },
    ),
    rebuild_placements=_REBUILD_PLACEMENTS,
    # dbo.sessions.failure_stage values that aren't stage keys -> the stage a restart should target.
    # "exit" and "provisioning" deliberately have no entry (a verdict, or no stage ever reached).
    failure_stage_map={
        **{p["rebuild_key"]: p["after_stage_key"] for p in _REBUILD_PLACEMENTS},
        "e2e": "remediation",
        "test_hardening": "remediation",
        "metrics_report": "adversarial-compliance",  # the retired metrics regression record
        # A failing criterion is a verdict, not a crash: report_gate records no run_failure, and
        # report_fix only one (guardrail_revert_failed) when it cannot set a violating lap aside.
        "report_gate": "metrics-exit",
        "report_fix": "metrics-exit",
    },
    # Pre-rename stage keys an old completed session's stored data may still carry.
    legacy_labels={
        "adversarial-audit": "Adversarial Audit",
        "dedup-simplify": "De-dup / Simplify",
        "license-audit": "License Audit",
        "exit": "Exit",
    },
    # Recorded by verify_node itself around every stage's own checks.
    wrapper_checks=WRAPPER_CHECKS,
)


def _assert_sandbox_leaves_dependency_free() -> int:
    """Every module the sandbox Dockerfile takes out of src/ (`COPY --from=src <path>`: the Stop
    hooks' python helpers, run inside the image with no package around them) must be a
    dependency-free leaf: no module-level project import. `from .sibling import` inside a
    try/except (with the bare `from sibling import` fallback the image path uses) is the one
    allowed shape; a top-level `from .x`, `from ..`, `from src` or `import src` would import fine
    in-process and break the first Stop hook in the sandbox. Returns the number of modules checked."""
    import re

    src = Path(__file__).resolve().parent
    dockerfile = (src.parent / "sandbox-image" / "Dockerfile").read_text(encoding="utf-8")
    leaves = re.findall(r"^COPY --from=src (\S+)", dockerfile, flags=re.M)
    assert leaves, "no `COPY --from=src` line in the sandbox Dockerfile -- path wrong?"
    for rel in leaves:
        path = src / rel
        assert path.is_file(), f"the sandbox Dockerfile COPYs {rel} but agent/src/{rel} does not exist"
        offenders = re.findall(r"^(?:from \.|from src\b|import src\b)[^\n]*", path.read_text(encoding="utf-8"), flags=re.M)
        assert not offenders, f"{rel} is COPYed into the sandbox but has a module-level project import: {offenders}"
    _assert_sandbox_codescan(dockerfile, [src / rel for rel in leaves])
    return len(leaves)


def _imports(path: Path) -> list[tuple[str, list[str], int]]:
    """Every import statement in a Python file, at any depth: (module, the names imported from it, relative level)."""
    import ast

    found: list[tuple[str, list[str], int]] = []
    for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
        if isinstance(node, ast.Import):
            found += [(alias.name, [], 0) for alias in node.names]
        elif isinstance(node, ast.ImportFrom):
            found.append((node.module or "", [alias.name for alias in node.names], node.level))
    return found


def _assert_sandbox_codescan(dockerfile: str, leaves: list[Path]) -> None:
    """The codescan modules the sandbox leaves import (`import codescan.x`, `from codescan.x import`, `from codescan
    import x`) and the hooks run (`pyHelper("codescan/x.py")`) come from the Dockerfile's codescan-src stage: each is
    COPYed into /opt/aidw-hooks/codescan/, imports only the standard library (only those files are there), and the
    stage fetches the very commit agent/uv.lock pins for ratifyr-codescan, so a Stop hook and the agent run the same
    code."""
    import re

    line = re.search(r"^COPY --from=codescan-src (.+) /opt/aidw-hooks/codescan/$", dockerfile, flags=re.M)
    assert line, "no `COPY --from=codescan-src <files> /opt/aidw-hooks/codescan/` line in the sandbox Dockerfile"
    copied = set(line.group(1).split())
    for leaf in leaves:
        for wanted in _codescan_modules_imported(leaf):
            assert f"{wanted}.py" in copied, f"{leaf.name} imports codescan.{wanted}, which the sandbox Dockerfile does not COPY"
    _assert_codescan_hooks_and_stdlib(copied)
    lock = (Path(__file__).resolve().parents[1] / "uv.lock").read_text(encoding="utf-8")
    locked = re.search(r"images\.git\?subdirectory=codescan&rev=([0-9a-f]{40})", lock)
    added = re.search(r"^ADD https://github\.com/ratifyr/images\.git#([0-9a-f]{40}):codescan/src/codescan /$", dockerfile, flags=re.M)
    assert locked and added and locked.group(1) == added.group(1), (
        "the sandbox Dockerfile's codescan-src commit must equal the ratifyr-codescan commit agent/uv.lock pins: "
        f"{added and added.group(1)} vs {locked and locked.group(1)}")


def _codescan_modules_imported(leaf: Path) -> list[str]:
    """The codescan modules one sandbox leaf imports: `import codescan.x` / `from codescan.x import` give x, `from
    codescan import x` gives x."""
    wanted: list[str] = []
    for module, names, level in _imports(leaf):
        if not level and module == "codescan":
            wanted += names
        elif not level and module.startswith("codescan."):
            wanted.append(module.split(".")[1])
    return wanted


def _assert_codescan_hooks_and_stdlib(copied: set[str]) -> None:
    """Every codescan module a hook runs (`pyHelper("codescan/x.py")`) is COPYed, and every COPYed one imports only the
    standard library."""
    import re
    import sys

    import codescan

    hooks = Path(__file__).resolve().parents[1] / "sandbox-image" / "hooks"
    run = {(hook.name, name) for hook in hooks.glob("*.mjs")
           for name in re.findall(r'pyHelper\("codescan/(\w+\.py)"', hook.read_text(encoding="utf-8"))}
    assert run, "no hook runs a codescan module -- check-design-static-stop.mjs's pyHelper path changed?"
    for hook_name, name in sorted(run):
        assert name in copied, f"{hook_name} runs codescan/{name}, which the sandbox Dockerfile does not COPY"
    package = Path(codescan.__file__).resolve().parent
    for name in copied:
        for module, _names, level in _imports(package / name):
            assert not level and module.split(".")[0] in sys.stdlib_module_names, (
                f"codescan/{name} is COPYed into the sandbox alone but imports {'.' * level}{module}: only the standard "
                "library is there")


def _unreferenced_checks(checks: list[Check]) -> list[str]:
    """Ids of declared checks nothing records. A check counts as recorded when a module-level name
    bound to it appears in a `log.<method>(NAME` / `fail(NAME` call, as the head of a `(NAME, ...)`
    pair a loop feeds into a log call, or as `NAME.id` (a tagged reason), or when its id literal appears somewhere other than a `Check("<id>"` declaration (the
    sandbox-copied stdlib helpers tag reasons with bare id strings)."""
    import re
    import sys

    src = Path(__file__).resolve().parent
    text = "\n".join(f.read_text(encoding="utf-8") for f in src.rglob("*.py"))
    modules = [m for n, m in list(sys.modules.items()) if n.startswith(__package__ or "src") and m is not None]
    missing = []
    for check in checks:
        names = {n for m in modules for n, v in vars(m).items() if v is check}
        by_name = any(
            re.search(
                rf"(?:log\.\w+|\bfail)\(\s*(?:\w+\.)?{re.escape(n)}\b"  # log.failed(NAME / fail(NAME
                rf"|[(\[,]\s*\(\s*{re.escape(n)}\s*,"  # (NAME, ...) pair iterated into a log call
                rf"|\b{re.escape(n)}\.id\b",  # NAME.id tagged reason
                text,
            )
            for n in names
        )
        literal = f'"{check.id}"'
        declared = len(re.findall(rf"Check\(\s*{re.escape(literal)}", text))
        if not by_name and text.count(literal) <= declared:
            missing.append(check.id)
    return missing


def _exec_calls(source: str, filename: str = "<source>") -> list[tuple[int, bool]]:
    """(line, classified) for every `exec_in_sandbox(...)` call in `source` (Auth Phase 3a, R2).
    Classified: it passes `runs_as=` with anything but a literal None, or forwards `**kwargs` (its
    caller's choice goes through). The retired `trusted=True` no longer counts. Parsed, not
    grepped: a call split over lines or a mention in a comment can't fool it. Pure."""
    import ast

    calls = []
    for node in ast.walk(ast.parse(source, filename=filename)):
        if not isinstance(node, ast.Call):
            continue
        func = node.func
        if (func.attr if isinstance(func, ast.Attribute) else getattr(func, "id", None)) != "exec_in_sandbox":
            continue
        calls.append((node.lineno, any(
            kw.arg is None or (kw.arg == "runs_as" and not (isinstance(kw.value, ast.Constant) and kw.value.value is None))
            for kw in node.keywords
        )))
    return calls


def _unclassified_exec_calls() -> tuple[int, list[str]]:
    """(calls scanned, unclassified): every `exec_in_sandbox(...)` call under agent/src and in the
    agent's top-level entry points (run_headless.py, main.py, ...), and the `path:line` of each one
    that doesn't say who runs it (_exec_calls). The entry points count too: run_headless.py's
    exit-report probe, outside agent/src, was missed by Task 3's classification and crashed a
    finished live run (Auth Phase 3a acceptance, thread 5e879fdc)."""
    src = Path(__file__).resolve().parent
    files = sorted(src.rglob("*.py")) + sorted(src.parent.glob("*.py"))
    total, found = 0, []
    for file in files:
        calls = _exec_calls(file.read_text(encoding="utf-8"), str(file))
        total += len(calls)
        found += [f"{file.relative_to(src.parent).as_posix()}:{line}" for line, classified in calls if not classified]
    return total, found


def _diff_paths(a: Any, b: Any, path: str = "") -> list[str]:
    """The dotted paths at which two JSON-like values differ, recursing through dicts and equal-length lists."""
    if isinstance(a, dict) and isinstance(b, dict):
        return [p for k in sorted(set(a) | set(b)) for p in _diff_paths(a.get(k), b.get(k), f"{path}.{k}")]
    if isinstance(a, list) and isinstance(b, list) and len(a) == len(b):
        return [p for i, (x, y) in enumerate(zip(a, b)) for p in _diff_paths(x, y, f"{path}[{i}]")]
    return [] if a == b else [path]


def _demo_stage_keys() -> tuple[Any, ...]:
    """Self-check: every stage sits in exactly one tab and once in the run order, every row carries a
    description, gate policies cover every mode, and the verifier registry matches the gates; returns what the
    later checks need."""
    import dataclasses
    import json

    p = PIPELINE
    spec_keys = {s.key for s in p.stages}
    all_keys = spec_keys | set(_PLAIN_STAGES)

    tab_keys = [k for t in p.tabs for k in t.stage_keys]
    assert sorted(tab_keys) == sorted(all_keys), f"each stage must sit in exactly one tab: {tab_keys}"
    assert len({t.id for t in p.tabs}) == len(p.tabs)
    assert sorted(p.order) == sorted(all_keys), f"order must cover every stage once: {p.order}"
    for t in p.tabs:
        assert set(t.enable_after) <= all_keys, t.id
        # Only a human-gated stage is ever "ready for review"; without one the tab would open
        # solely on the durable current_stage fallback.
        if t.enable_on_review:
            assert any((s := p.stage(k)) and s.requires_human_gate for k in t.stage_keys), t.id

    # Every Overview row explains itself: each stage and each rebuild placement carries a one-liner.
    for t in p.describe()["tabs"]:
        for st in t["stages"]:
            assert st["description"], f"{st['key']}: stage needs a description"
    for placement in p.rebuild_placements:
        assert placement["description"], f"{placement['rebuild_key']}: placement needs a description"

    for s in p.stages:
        assert s.label, f"{s.key}: StageSpec needs a label"
        if s.gate is None:
            continue
        assert set(s.gate.policy) == set(CODE_GEN_MODES), s.key
        assert not (s.gate.persists and "off" in s.gate.policy.values()), f"{s.key}: persists gate is off in a mode"

    return _demo_verifier_registry_keys(dataclasses, json, p, spec_keys)


def _demo_verifier_registry_keys(dataclasses, json, p, spec_keys) -> tuple[Any, ...]:
    """Self-check, continued from _demo_stage_keys: verifier registry keys == the verify node names _wire_stage builds."""
    # verifier registry keys == the verify node names _wire_stage builds.
    before_review = {s.key for s in p.stages if s.deterministic_verify is not None}
    assert set(p.verifiers) == {f"{k}_verify" for k in spec_keys if p.stage(k).gate is not None}  # type: ignore[union-attr]
    return before_review, dataclasses, json, p


def _demo_verifiers_and_descriptor(before_review: Any, json: Any, p: Any) -> Any:
    """Self-check: verify nodes in the built graph match the deterministic verifiers, the descriptor serializes,
    and stopped_at, failure_gate and the mode-picker cards behave; returns the descriptor."""
    verify_nodes = {n for n in graph.build_graph().nodes if n.endswith("_verify")}
    assert verify_nodes == {f"{k}_verify" for k in before_review}, verify_nodes
    for key in before_review:
        assert p.verifiers[f"{key}_verify"] is p.stage(key).deterministic_verify  # type: ignore[union-attr]
    # after_submit gates (tech-stack) are real verifiers but run inside the gate node, never as a node.
    after_submit = {s.key for s in p.stages if s.gate is not None and s.gate.timing == "after_submit"}
    assert after_submit == {"tech-stack"}, after_submit
    assert {f"{k}_verify" for k in after_submit} <= set(p.verifiers) and not verify_nodes & {f"{k}_verify" for k in after_submit}
    assert p.verifiers["specification_verify"] is graph._verify_specification_ledger

    described = p.describe()
    json.dumps(described)

    return _demo_popup_cards(p, described)


def _demo_popup_cards(p: Any, described) -> Any:
    """Self-check, continued from _demo_verifiers_and_descriptor: Popup cards: the inert warning card leads, disabled and never a real mode id."""
    # Popup cards: the inert warning card leads, disabled and never a real mode id; then every real
    # mode, enabled, same order; YOLO's popup-only label leaves `modes` itself alone.
    assert "r_ac_to_tests" in described["retry_in_place_failures"], described["retry_in_place_failures"]
    # Where a failed run stopped: the failure, not the crash-report pass's current_stage.
    tests_label = p.label("ac-to-tests")
    assert p.stopped_at("r_ac_to_tests", "metrics-exit") == f"Red Gate (after {tests_label})"
    assert p.stopped_at("plan", "metrics-exit") == p.label("plan")
    assert p.stopped_at("e2e", "metrics-exit") == f"the step after {p.label('remediation')}"
    assert p.stopped_at("exit", "metrics-exit") == p.label("metrics-exit") and p.stopped_at(None, None) is None
    # The gate that shows a failure: the red gate's on the Tests tab's gate, a stage's on its own.
    assert p.failure_gate("r_ac_to_tests") == {"tab_id": "tests", "button": "Open Tests gate"}
    assert p.failure_gate("plan") == {"tab_id": "plan", "button": "Open Plan gate"}
    assert p.failure_gate("e2e") is None and p.failure_gate("exit") is None and p.failure_gate(None) is None
    # The report loop: its own row after Metrics & Exit, recovered from the Report tab's gate.
    assert p.stopped_at("r_report", "metrics-exit") == f"Report fix (after {p.label('metrics-exit')})"
    assert p.failure_gate("r_report") == {"tab_id": "report", "button": "Open Report gate"}
    assert p.failure_stage_map["report_gate"] == p.failure_stage_map["report_fix"] == "metrics-exit"
    assert "r_report" in described["retry_in_place_failures"]
    warning, *picker = described["mode_picker"]
    assert warning["disabled"] and not warning["default"] and warning["id"] not in CODE_GEN_MODES, warning
    assert [m["id"] for m in picker] == [m["id"] for m in described["modes"]] and not any(m["disabled"] for m in picker)
    assert picker[0]["label"] == _MODE_PICKER_LABELS["yolo"] != described["modes"][0]["label"], picker[0]
    return described


def _demo_yolo_flip(dataclasses: Any, described: Any, p: Any) -> None:
    """Self-check: making Code blocking in yolo changes exactly one descriptor value, every declared check is
    recorded somewhere, sandbox leaf modules stay dependency-free, and every exec_in_sandbox call says who runs
    it."""
    # Acceptance flip: Code blocking in yolo is a one-field edit that changes exactly one value.
    def _flip(s: graph.StageSpec) -> graph.StageSpec:
        """The StageSpec with minimal-code-to-green's yolo policy set to blocking; any other stage unchanged."""
        if s.key != "minimal-code-to-green" or s.gate is None:
            return s
        return dataclasses.replace(s, gate=dataclasses.replace(s.gate, policy={**s.gate.policy, "yolo": "blocking"}))

    flipped_specs = tuple(_flip(s) for s in p.stages)
    flipped = dataclasses.replace(p, stages=flipped_specs).describe()
    code_tab = next(i for i, t in enumerate(p.tabs) if t.id == "code")
    assert _diff_paths(described, flipped) == [f".tabs[{code_tab}].stages[0].gate.policy.yolo"], _diff_paths(described, flipped)
    assert PIPELINE.stage("minimal-code-to-green").gate.policy["yolo"] == "off"  # type: ignore[union-attr]
    graph._demo_route_policy_matrix(list(flipped_specs))  # routing follows the flipped policy

    # Every gate declares checks; ids are unique within a gate and never collide with a wrapper id;
    # every declared check is actually recorded somewhere.
    wrapper_ids = {c.id for c in p.wrapper_checks}
    assert len(wrapper_ids) == len(p.wrapper_checks)
    all_checks: list[Check] = list(p.wrapper_checks)
    for s in p.stages:
        if s.gate is None:
            continue
        ids = [c.id for c in s.gate.checks]
        assert ids, f"{s.key}: gate declares no checks"
        assert len(ids) == len(set(ids)), f"{s.key}: duplicate check ids {ids}"
        assert not wrapper_ids & set(ids), f"{s.key}: check id collides with a wrapper check"
        all_checks += [c for c in s.gate.checks if c not in all_checks]
    unreferenced = _unreferenced_checks(all_checks)
    assert not unreferenced, f"declared but never recorded: {unreferenced}"
    # The in-turn (Stop hook) coverage table names only real checks.
    from .gates.checks import IN_TURN_CHECKS
    unknown_in_turn = set(IN_TURN_CHECKS) - {c.id for c in all_checks}
    assert not unknown_in_turn, f"IN_TURN_CHECKS names unknown check ids: {sorted(unknown_in_turn)}"
    probe = Check("demo." + "never_recorded", "x", "x", "blocking")  # split: no literal for the scan to find
    assert _unreferenced_checks([probe]) == [probe.id]

    leaves = _assert_sandbox_leaves_dependency_free()
    assert leaves >= 13, f"only {leaves} sandbox leaf modules found -- Dockerfile path wrong?"
    import tempfile
    with tempfile.TemporaryDirectory() as tmp:  # every import form, nested ones too
        sample = Path(tmp) / "sample.py"
        sample.write_text("import codescan.rules\nfrom codescan import sarif as s\ndef f():\n    import jinja2\n"
                          "    from . import x\n", encoding="utf-8")
        assert _imports(sample) == [("codescan.rules", [], 0), ("codescan", ["sarif"], 0), ("jinja2", [], 0),
                                    ("", ["x"], 1)], _imports(sample)

    # R2: every exec says who runs it (Auth Phase 3a, Task 3 closed). The rule itself first: a call
    # with no runs_as, an explicit runs_as=None or only the retired trusted=True is unclassified; a
    # real value, or **kwargs forwarding the caller's own, is classified.
    probe = (
        "p.exec_in_sandbox(t, 'a')\n"
        "p.exec_in_sandbox(t, 'b', runs_as=None)\n"
        "p.exec_in_sandbox(t, 'c', trusted=True)\n"
        "p.exec_in_sandbox(t, 'd', runs_as='platform')\n"
        "p.exec_in_sandbox(t, 'e', **kw)\n"
        "exec_in_sandbox(t, 'f', timeout_seconds=1,\n    runs_as=who)\n"
    )
    assert [(line, ok) for line, ok in _exec_calls(probe)] == [
        (1, False), (2, False), (3, False), (4, True), (5, True), (6, True)], _exec_calls(probe)
    scanned, unclassified = _unclassified_exec_calls()
    assert scanned > 100, f"only {scanned} exec_in_sandbox calls found -- path wrong?"
    assert not unclassified, f"exec_in_sandbox call(s) that don't say who runs them (runs_as=): {unclassified}"
    print(f"pipeline_layout self-check: all assertions passed ({leaves} sandbox leaves dependency-free, {scanned} execs classified)")


def _demo() -> None:
    """`cd agent && uv run python -m src.pipeline_layout`."""
    before_review, dataclasses, json, p = _demo_stage_keys()
    described = _demo_verifiers_and_descriptor(before_review, json, p)
    _demo_yolo_flip(dataclasses, described, p)


if __name__ == "__main__":
    _demo()
