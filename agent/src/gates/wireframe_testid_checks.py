"""Pure, dependency-free (stdlib plus two sibling leaf modules) wireframe data-testid checks -- the ONE
implementation behind the plan gate's `plan.wireframe_testids` (diagram_gate.py), the code gate's
`code.wireframe_testids` (test_coverage_gate.py) and their same-turn Stop hooks
(check-plan-schema-stop.mjs, check-wireframe-testids-stop.mjs), which shell out to `python3` on the
copy in /opt/aidw-hooks/ (see wireframe_linkage_checks.py's header for why a
subprocess, not a JavaScript port).

A plan wireframe names the elements its criteria are about with data-testids; the code stage must
render each one, so a wireframe element the code never built is caught in the code stage's own turn
instead of by adversarial-compliance later. Only a wireframe citing a criterion this ticket touched
counts (`touched_ac_ids`: the stale-visual-review trigger set minus criteria delivered at birth, see
there) -- so an old screen whose code predates testids is never demanded. A value counts as rendered
when an application source file (not a test, not under .ai-dev-workflow/) holds it as a whole quoted
string -- "x", 'x' or `x` -- so JSX, Razor, Angular `[attr.data-testid]="'x'"`, Vue
`:data-testid="'x'"` and string constants all match, while a bare identifier or an id-suffixed
template (`note-row-${id}`) does not.

CLI (`python3 wireframe_testid_checks.py --check-hook`), stdin JSON, every key optional:
`{"wireframes": [{"screen", "ac_ids", "html_source"}], "ledger_entries": [...], "run_id": "...",
"bug_affected_ac_ids": [...], "required": {screen: [testid]}, "source_texts": {path: text}}`.
`required` is computed from the first four keys unless sent. stdout JSON: `{"required": {...},
"plan_problems": [...], "missing": {screen: [testid]}}` (`missing` only when `source_texts` was sent).
"""

from __future__ import annotations

import re
from typing import Any

try:  # package context (agent/src/gates)
    from .wireframe_linkage_checks import reopened_or_changed_ac_ids
    from .write_scope_checks import _is_application_source, _is_pipeline_owned, _is_test_path, check_hook_cli
except ImportError:  # staged script context (/opt/aidw-hooks/): flat sibling imports
    from wireframe_linkage_checks import reopened_or_changed_ac_ids  # type: ignore[no-redef]
    from write_scope_checks import (  # type: ignore[no-redef]
        _is_application_source,
        _is_pipeline_owned,
        _is_test_path,
        check_hook_cli,
    )

# Double-quoted, single-quoted, or unquoted (valid HTML: `data-testid=note-row`) attribute values.
_TESTID_RE = re.compile(
    r"""(?<![\w-])data-testid\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'=<>`]+))""", re.IGNORECASE,
)


def wireframe_testids(html: str) -> list[str]:
    """Every data-testid value in a wireframe's HTML, first-seen order, deduped, blanks dropped. Pure."""
    return list(dict.fromkeys(
        value for m in _TESTID_RE.finditer(html or "") if (value := (m.group(1) or m.group(2) or m.group(3) or "").strip())
    ))


def touched_ac_ids(
    ledger_entries: list[dict[str, Any]], run_id: str, bug_affected_ac_ids: set[str],
) -> set[str]:
    """The criteria whose screens this ticket must render -- the one trigger set every testid check
    uses. `reopened_or_changed_ac_ids` (new or revised this run, or bug-reopened), minus criteria
    delivered at birth: first seen this run yet already stamped coded. That is a brownfield repo's
    baseline, reverse-engineered and approved as delivered inside the first ticket's own run -- its
    screens already exist, and gates never send delivered work back. A ticket's own new criterion
    gets `coded_run_id` only at metrics, and revising a criterion's wording clears it, so both stay
    in; bug-reopened ids always stay in. Pure."""
    born_delivered = {
        e.get("id") for e in ledger_entries
        if e.get("kind") == "acceptance_criterion" and e.get("first_seen_run_id") == run_id and e.get("coded_run_id")
    }
    return (reopened_or_changed_ac_ids(ledger_entries, run_id, bug_affected_ac_ids) - born_delivered) | bug_affected_ac_ids


def required_testids(wireframes: list[dict[str, Any]], touched_ac_ids: set[str]) -> dict[str, list[str]]:
    """{screen: its data-testids} for each wireframe citing a criterion in `touched_ac_ids`; a
    wireframe of an untouched screen is left out. Pure."""
    return {
        wf.get("screen") or "?": wireframe_testids(wf.get("html_source") or "")
        for wf in wireframes
        if set(wf.get("ac_ids") or []) & touched_ac_ids
    }


def check_wireframe_testids(required: dict[str, list[str]]) -> list[str]:
    """The plan check: a touched wireframe that declares no data-testid at all. Pure."""
    return [
        f"wireframe {screen!r} cites a criterion this ticket touches but declares no data-testid -- give "
        "every element a cited criterion is about (headings, the list, each row, badges, error and empty "
        "states, buttons, inputs) a kebab-case data-testid; a repeated element shares one name "
        "(note-row), never an id-suffixed one (note-row-1)"
        for screen, ids in required.items()
        if not ids
    ]


def is_app_source(path: str) -> bool:
    """An application source file: not a test, not pipeline-owned (.ai-dev-workflow/ etc.), not a
    manifest/config -- test_coverage_gate._application_source_files' own filter. Pure."""
    return not _is_pipeline_owned(path) and not _is_test_path(path) and _is_application_source(path)


def missing_testids(required: dict[str, list[str]], source_texts: dict[str, str]) -> dict[str, list[str]]:
    """{screen: the testids no application source file holds as a whole quoted string}; screens with
    none missing are left out. Texts of non-application paths are ignored. Pure."""
    texts = [t for p, t in source_texts.items() if is_app_source(p)]

    def rendered(testid: str) -> bool:
        """Whether `testid` appears as a quoted string literal (single, double or backtick) in any rendered
        text."""
        literal = re.compile(rf"""(["'`]){re.escape(testid)}\1""")
        return any(literal.search(t) for t in texts)

    return {
        screen: missing
        for screen, ids in required.items()
        if (missing := [i for i in ids if not rendered(i)])
    }


def run_check_hook(payload: dict[str, Any]) -> dict[str, Any]:
    """Everything the `--check-hook` CLI reports -- see this module's header."""
    required = payload.get("required")
    if not isinstance(required, dict):
        touched = (
            touched_ac_ids(
                payload.get("ledger_entries") or [], payload["run_id"], set(payload.get("bug_affected_ac_ids") or []),
            )
            if payload.get("run_id") else set()
        )
        required = required_testids(payload.get("wireframes") or [], touched)
    result: dict[str, Any] = {"required": required, "plan_problems": check_wireframe_testids(required)}
    if isinstance(payload.get("source_texts"), dict):
        result["missing"] = missing_testids(required, payload["source_texts"])
    return result


def _demo() -> None:
    """Self-check: `cd agent && uv run python -m src.gates.wireframe_testid_checks`."""
    # Extraction: double and single quotes, repeated names deduped, blanks/look-alikes dropped.
    html = ('<ul data-testid="note-list"><li data-testid="note-row">a</li><li data-testid="note-row">b</li>'
            "<span data-testid='note-badge'>x</span><p data-testid=\"\"></p><i aria-data-testid=\"no\"></i></ul>")
    assert wireframe_testids(html) == ["note-list", "note-row", "note-badge"], wireframe_testids(html)
    assert wireframe_testids("<div>no ids</div>") == [] and wireframe_testids("") == []
    # Unquoted values are valid HTML too.
    unquoted = "<em data-testid=note-empty>none</em><b DATA-TESTID = note-total>0</b>"
    assert wireframe_testids(unquoted) == ["note-empty", "note-total"], wireframe_testids(unquoted)

    # touched_ac_ids, a brownfield repo's first ticket: the baseline pass reverse-engineered US-0002.1
    # this run (r1) and approved it as delivered, so its screen is never demanded -- unless the ticket
    # reopens it as a bug. The ticket's own new criterion and a revised older one are demanded.
    brownfield = [
        {"id": "US-0002.1", "kind": "acceptance_criterion", "first_seen_run_id": "r1", "coded_run_id": "r1"},
        {"id": "US-0003.1", "kind": "acceptance_criterion", "first_seen_run_id": "r1"},
        {"id": "US-0004.1", "kind": "acceptance_criterion", "first_seen_run_id": "r0", "last_revised_run_id": "r1",
         "coded_run_id": "r0"},
    ]
    assert touched_ac_ids(brownfield, "r1", set()) == {"US-0003.1", "US-0004.1"}, touched_ac_ids(brownfield, "r1", set())
    assert touched_ac_ids(brownfield, "r1", {"US-0002.1"}) == {"US-0002.1", "US-0003.1", "US-0004.1"}
    screens = [
        {"screen": "existing", "ac_ids": ["US-0002.1"], "html_source": '<div data-testid="existing-list"></div>'},
        {"screen": "new", "ac_ids": ["US-0003.1"], "html_source": '<div data-testid="new-form"></div>'},
    ]
    out = run_check_hook({"wireframes": screens, "ledger_entries": brownfield, "run_id": "r1"})
    assert out["required"] == {"new": ["new-form"]}, out
    out = run_check_hook({"wireframes": screens, "ledger_entries": brownfield, "run_id": "r1",
                          "bug_affected_ac_ids": ["US-0002.1"]})
    assert out["required"] == {"existing": ["existing-list"], "new": ["new-form"]}, out

    # Only a wireframe citing a touched criterion is required.
    wfs = [
        {"screen": "notes", "ac_ids": ["US-0001.1"], "html_source": html},
        {"screen": "legacy", "ac_ids": ["US-0002.1"], "html_source": '<div data-testid="old-thing"></div>'},
    ]
    required = required_testids(wfs, {"US-0001.1"})
    assert required == {"notes": ["note-list", "note-row", "note-badge"]}, required
    assert required_testids(wfs, set()) == {}

    # Plan check: a touched wireframe with no testid is a problem; an untouched one never is.
    bare = [{"screen": "bare", "ac_ids": ["US-0001.1"], "html_source": "<div>Notes</div>"}]
    assert any("'bare'" in p and "no data-testid" in p for p in check_wireframe_testids(required_testids(bare, {"US-0001.1"})))
    assert check_wireframe_testids(required_testids(bare, {"US-0009.9"})) == []
    assert check_wireframe_testids(required) == []

    # Missing-in-source: a whole quoted string in an application file counts; the same value only in a
    # test file, under .ai-dev-workflow/, or in a non-source file still counts as missing.
    sources = {
        "apps/web/src/Notes.tsx": '<ul data-testid="note-list">{notes.map(n => <li data-testid="note-row" />)}</ul>',
        "apps/web/tests/e2e/notes.spec.ts": "page.getByTestId('note-badge')",
        ".ai-dev-workflow/plan/wireframes/notes.html": html,
        "README.md": '"note-badge"',
    }
    assert missing_testids(required, sources) == {"notes": ["note-badge"]}, missing_testids(required, sources)
    sources["apps/web/Pages/Notes.cshtml"] = '<span data-testid="note-badge">'
    assert missing_testids(required, sources) == {}

    # Only a whole quoted string: a bare identifier, a path or a CSS class mentioning the name, and an
    # id-suffixed template, never satisfy it (getByTestId('note-row') matches exactly).
    loose = {"apps/web/src/Page.tsx": (
        "import Notes from './notes'; const title = getTitle(); .note-row {}\n"
        "<li data-testid={`note-row-${note.id}`} />"
    )}
    assert missing_testids({"s": ["title", "notes", "note-row"]}, loose) == {"s": ["title", "notes", "note-row"]}
    # JSX, Razor, Angular property binding, Vue binding and string constants all do.
    frameworks = {
        "a/Row.jsx": '<li data-testid="note-row" />',
        "a/Badge.razor": '<span data-testid="note-badge">@n.Badge</span>',
        "a/list.component.html": "<ul [attr.data-testid]=\"'note-list'\"></ul>",
        "a/Empty.vue": "<p :data-testid=\"'note-empty'\">none</p>",
        "a/ids.ts": "export const TOTAL = `note-total`;",
    }
    ids = ["note-row", "note-badge", "note-list", "note-empty", "note-total"]
    assert missing_testids({"s": ids}, frameworks) == {}, missing_testids({"s": ids}, frameworks)

    # CLI shape: required from the ledger trigger set, missing only when source_texts is sent.
    ledger = [{"id": "US-0001.1", "kind": "acceptance_criterion", "first_seen_run_id": "r1"},
              {"id": "US-0002.1", "kind": "acceptance_criterion", "first_seen_run_id": "r0"}]
    out = run_check_hook({"wireframes": wfs + bare, "ledger_entries": ledger, "run_id": "r1"})
    assert set(out["required"]) == {"notes", "bare"} and len(out["plan_problems"]) == 1 and "missing" not in out, out
    out = run_check_hook({"wireframes": wfs, "ledger_entries": ledger, "run_id": "r0", "source_texts": {}})
    assert out["missing"] == {"legacy": ["old-thing"]}, out
    assert run_check_hook({"wireframes": wfs, "ledger_entries": ledger})["required"] == {}, "no run_id: nothing touched"
    out = run_check_hook({"required": {"notes": ["note-row"]}, "source_texts": sources})
    assert out["missing"] == {}, out
    print("wireframe_testid_checks self-check: all assertions passed")


if __name__ == "__main__":
    check_hook_cli(run_check_hook, _demo)
