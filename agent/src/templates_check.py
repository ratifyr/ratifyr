"""Checks a ratifyr/stacks checkout (config.TEMPLATES_DIR) before the agent uses it. Stdlib only.

main.py's lifespan runs check() and refuses to start on any problem, naming the directory and each
problem. The same check is the CLI a fork's CI runs from the published agent image:

    docker run --rm -v "$PWD:/stacks:ro" <agent image> python -m src.templates_check /stacks

Exit 0 = valid; exit 1 = every problem printed, one per line. Warnings (a stack's `runtimes` major
that is not baked into the toolchain but that bootstrap.sh installs on demand) are printed as
"warning: ..." and logged by the lifespan check; they never refuse a start.

The baked set is sandbox/baked-runtimes.json, a copy of ratifyr/images' tools.lock.json `sdks` majors.
The authoritative check is the sandbox build itself: agent/sandbox-image/Dockerfile compares this file
with the SDKs the image really contains (`dotnet --list-sdks`, mise's system Node installs, the baked
CPythons) and fails the build on any difference. `--check-baked` stays as a local convenience against a
sibling images checkout, wired into nothing:

    python -m src.templates_check --check-baked <images tools.lock.json>   # exit 1 when they disagree
"""

from __future__ import annotations

import json
import logging
import re
import sys
from collections.abc import Callable
from pathlib import Path

logger = logging.getLogger(__name__)

SCHEMA_VERSIONS = range(1, 2)  # stacks.json schema versions this agent reads
ID_RE = re.compile(r"[a-z0-9][a-z0-9-]{1,63}")
# The AGENTS.md paragraph per convention ecosystem (preflight_nodes._Ecosystem.key; its self-check
# holds the two lists equal).
GUIDANCE_KEYS = ("dotnet", "node", "python", "design")
# Written into a target repo and upgraded by version stamp (preflight_nodes._write_if_outdated): each
# must keep the sentinel and the stamp, or repositories onboarded earlier never receive a change.
STAMPED_FILES = ("dotnet/Directory.Build.props", "python/ruff.toml", "python/mypy.ini")
SENTINEL = "DO NOT MODIFY THIS FILE DURING FEATURE WORK"
STAMP_RE = re.compile(r"aidw-template-version:\s*\d+")
# Read by fixed path (preflight_nodes, graph.py's ac-to-tests prompt).
REQUIRED_FILES = ("agents-md/AGENTS.md", "github/copilot-instructions.md", "playwright/playwright.config.ts")
# A stack's sample under samples/<id>/ (start_file.sample, the start-file finish): both files or neither.
SAMPLE_FILES = ("appscan.json", "ci.yml")
# A stack's optional `runtimes`: majors (strings) of the runtimes the sandbox can install at all --
# bootstrap.sh installs .NET (global.json, dotnet-install.sh), Node (mise) and Python 3 (uv) on demand,
# nothing else. A key outside this table, or a value that is not a major, is a refusal; a well-formed
# major that is not baked is a warning (installed at session start, needs the network and the vendor).
RUNTIME_RE = {"dotnet": re.compile(r"[1-9][0-9]?"), "node": re.compile(r"[1-9][0-9]?"), "python": re.compile(r"3\.[0-9]{1,2}")}
BAKED_RUNTIMES = Path(__file__).resolve().parent / "sandbox" / "baked-runtimes.json"


def baked_runtimes() -> dict[str, list[str]]:
    """The toolchain's baked majors per runtime, newest first (sandbox/baked-runtimes.json)."""
    return dict(json.loads(BAKED_RUNTIMES.read_text(encoding="utf-8"))["runtimes"])


def baked_from_lock(lock: dict[str, object]) -> dict[str, list[str]]:
    """The baked majors a ratifyr/images tools.lock.json `sdks` block describes, in its order."""
    sdks = lock["sdks"]
    if not isinstance(sdks, dict):
        raise ValueError("tools.lock.json has no sdks block")
    return {name: [str(e["major"]) for e in entries] for name, entries in sdks.items() if not name.startswith("_")}


def _check_runtimes(where: str, runtimes: object, baked: dict[str, list[str]], warnings: list[str]) -> list[str]:
    """Problems with one entry's `runtimes`; a well-formed but unbaked major goes to `warnings`."""
    if not isinstance(runtimes, dict) or not runtimes:
        return [f'{where}: runtimes must be a non-empty object such as {{"node": "26"}}']
    found: list[str] = []
    for name, major in runtimes.items():
        rx = RUNTIME_RE.get(name)
        if rx is None:
            found.append(f"{where}: runtimes.{name} is not a runtime the sandbox can install (it installs: {', '.join(RUNTIME_RE)})")
        elif not isinstance(major, str) or not rx.fullmatch(major):
            found.append(f"{where}: runtimes.{name} {major!r} must be a major version string matching {rx.pattern}")
        elif major not in baked.get(name, []):
            warnings.append(f"{where}: runtimes.{name} {major} is not baked into the toolchain (baked: {', '.join(baked.get(name, [])) or 'none'}); "
                            "bootstrap.sh installs it at session start, which needs the network and a vendor that still ships it")
    return found


def _title(text: str) -> str:
    """The picker's title: the first `# ` heading (app_discovery._markdown_title)."""
    return next((line[2:].strip() for line in text.splitlines() if line.startswith("# ")), "")


def _check_stacks(root: Path, stacks: list[object], warnings: list[str]) -> list[str]:
    """Problems in stacks.json's `stacks` list (shape, unique ids and titles, files present, runtimes); appends
    non-fatal notes to `warnings`."""
    found: list[str] = []
    ids: set[str] = set()
    titles: dict[str, str] = {}
    for i, entry in enumerate(stacks):
        where = f"stacks[{i}]"
        if not isinstance(entry, dict):
            found.append(f"{where} must be an object")
            continue
        sid, file, ui = entry.get("id"), entry.get("file"), entry.get("ui")
        if not isinstance(sid, str) or not ID_RE.fullmatch(sid):
            found.append(f"{where}: id {sid!r} must match {ID_RE.pattern}")
        elif sid in ids:
            found.append(f"{where}: duplicate id {sid!r}")
        else:
            ids.add(sid)
            found += _check_sample(root, where, sid)
        if not isinstance(ui, bool):
            found.append(f"{where}: ui must be true or false")
        if "runtimes" in entry:
            found += _check_runtimes(where, entry["runtimes"], baked_runtimes(), warnings)
        if not isinstance(file, str) or not file.startswith("tech_stacks/") or ".." in Path(file).parts:
            found.append(f"{where}: file {file!r} must be a path under tech_stacks/")
            continue
        if not (root / file).is_file():
            found.append(f"{where}: file {file} does not exist")
            continue
        title = _title((root / file).read_text(encoding="utf-8"))
        if not title:
            found.append(f"{where}: {file} needs a '# ' title heading (the picker shows it)")
        elif title in titles:
            found.append(f"{where}: title {title!r} is also {titles[title]}'s (a picked document is matched back by title)")
        else:
            titles[title] = file
    return found


def _check_sample(root: Path, where: str, sid: str) -> list[str]:
    """A stack's sample is both samples/<id>/appscan.json and samples/<id>/ci.yml, or neither (the stacks repo's
    validate.py rule): the start file seeds a repository's appscan.json, the workflow its CI."""
    have = [rel for rel in SAMPLE_FILES if (root / "samples" / sid / rel).is_file()]
    if len(have) == 1:
        return [f"{where}: samples/{sid}/ has {have[0]} alone; a sample is {' and '.join(SAMPLE_FILES)}, or neither"]
    return []


def check(root: Path, warnings: list[str] | None = None) -> list[str]:
    """Every problem with the checkout at `root`, [] when it is usable. Warnings are logged, and also
    appended to `warnings` when the caller passes a list (the CLI prints them)."""
    noted: list[str] = []
    try:
        return _check(root, noted)
    finally:
        for warning in noted:
            logger.warning("templates check: %s", warning)
        if warnings is not None:
            warnings.extend(noted)


def _load_manifest(root: Path) -> tuple[dict | None, list[str]]:
    """(stacks.json as a dict, []) or (None, [the one problem that stops the check]): a missing
    directory, a missing or unreadable stacks.json, or one that is not a JSON object."""
    if not root.is_dir():
        return None, [f"{root} is not a directory (fetch it with agent/fetch-templates.sh, or set AIDW_TEMPLATES_DIR)"]
    try:
        manifest = json.loads((root / "stacks.json").read_text(encoding="utf-8"))
    except FileNotFoundError:
        return None, ["stacks.json is missing"]
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        return None, [f"stacks.json is not valid JSON: {exc}"]
    if not isinstance(manifest, dict):
        return None, ["stacks.json must be an object"]
    return manifest, []


def _check_files(root: Path) -> list[str]:
    """The guidance, required and stamped files that are missing, and stamped files that lost their
    sentinel line or version stamp."""
    found = [f"{key}/guidance.md is missing (appended to AGENTS.md)" for key in GUIDANCE_KEYS if not (root / key / "guidance.md").is_file()]
    found += [f"{rel} is missing" for rel in (*REQUIRED_FILES, *STAMPED_FILES) if not (root / rel).is_file()]
    for rel in STAMPED_FILES:
        path = root / rel
        if path.is_file() and not (SENTINEL in (text := path.read_text(encoding="utf-8")) and STAMP_RE.search(text)):
            found.append(f"{rel} must keep the '{SENTINEL}' line and an 'aidw-template-version: N' stamp")
    return found


def _check(root: Path, warnings: list[str]) -> list[str]:
    """Every problem found in the templates checkout at `root` (missing directory, unreadable or malformed
    stacks.json, missing files); an empty list means it is usable."""
    manifest, fatal = _load_manifest(root)
    if manifest is None:
        return fatal
    found: list[str] = []
    version = manifest.get("schema_version")
    if not isinstance(version, int) or version not in SCHEMA_VERSIONS:
        found.append(f"stacks.json schema_version is {version!r}; this agent reads {SCHEMA_VERSIONS.start}..{SCHEMA_VERSIONS.stop - 1}")
    stacks = manifest.get("stacks")
    if isinstance(stacks, list) and stacks:
        found += _check_stacks(root, stacks, warnings)
    else:
        found.append('stacks.json needs a non-empty "stacks" list')
    return found + _check_files(root)


def _demo_runtimes(good: Path, root: Path, write: Callable[[Path, str, str], None],
                   manifest: Callable[[list[dict[str, object]]], str], stack: dict[str, object]) -> None:
    """A baked major is clean; an unbaked but installable one is a warning, never a problem."""
    import shutil

    shutil.copytree(good, root)
    newest = {name: majors[0] for name, majors in baked_runtimes().items()}
    write(root, "stacks.json", manifest([{**stack, "runtimes": newest}]))
    noted: list[str] = []
    assert check(root, noted) == [] and noted == [], noted
    write(root, "stacks.json", manifest([{**stack, "runtimes": {"node": "22"}}]))
    assert check(root, noted) == [] and len(noted) == 1 and "runtimes.node 22 is not baked" in noted[0], noted


def _demo_baked_lock() -> None:
    """baked_from_lock reads the sdks majors; the committed copy equals the sibling images lock when present."""
    lock: dict[str, object] = {"sdks": {"_doc": "x", "node": [{"major": "26"}, {"major": "24"}], "python": [{"major": "3.15"}]}}
    assert baked_from_lock(lock) == {"node": ["26", "24"], "python": ["3.15"]}
    assert set(baked_runtimes()) == set(RUNTIME_RE), "the baked set covers exactly the installable runtimes"
    sibling = Path(__file__).resolve().parents[3] / "images" / "tools.lock.json"
    if sibling.is_file():
        derived = baked_from_lock(json.loads(sibling.read_text(encoding="utf-8")))
        assert derived == baked_runtimes(), f"sandbox/baked-runtimes.json disagrees with {sibling}: {derived}"


def _demo() -> None:
    """Self-check: `cd agent && uv run python -m src.templates_check`. Builds a valid checkout, then
    breaks copies of it one way each and asserts every break is named; the fetched checkout
    (agent/templates) must be valid too when present."""
    import shutil
    import tempfile

    def write(root: Path, rel: str, text: str) -> None:
        """Writes a file under the scratch checkout, creating its parent directories."""
        (root / rel).parent.mkdir(parents=True, exist_ok=True)
        (root / rel).write_text(text, encoding="utf-8")

    stamped = f"{SENTINEL}\naidw-template-version: 1\n"
    with tempfile.TemporaryDirectory() as tmp:
        good = Path(tmp) / "good"
        # A one-stack fork: its own id, nothing of the default catalog.
        write(good, "stacks.json", json.dumps({"schema_version": 1, "stacks": [
            {"id": "acme-portal", "file": "tech_stacks/acme-portal.md", "ui": True}]}))
        write(good, "tech_stacks/acme-portal.md", "# Acme Portal\n\nbody\n")
        for key in GUIDANCE_KEYS:
            write(good, f"{key}/guidance.md", f"## {key}\n")
        for rel in REQUIRED_FILES:
            write(good, rel, "x\n")
        for rel in STAMPED_FILES:
            write(good, rel, stamped)
        assert check(good) == [], check(good)

        def manifest(stacks: list[dict[str, object]], version: object = 1) -> str:
            """A stacks.json body with the given stacks and schema_version."""
            return json.dumps({"schema_version": version, "stacks": stacks})

        two: list[dict[str, object]] = [{"id": "acme-portal", "file": "tech_stacks/acme-portal.md", "ui": True},
               {"id": "acme-portal", "file": "tech_stacks/acme-portal.md", "ui": "yes"}]
        breaks = {
            "missing stack file": (lambda r: (r / "tech_stacks/acme-portal.md").unlink(), "does not exist"),
            "duplicate id": (lambda r: write(r, "stacks.json", manifest(two)), "duplicate id 'acme-portal'"),
            "duplicate title": (lambda r: write(r, "stacks.json", manifest(
                [two[0], {"id": "acme-two", "file": "tech_stacks/acme-portal.md", "ui": True}])), "title 'Acme Portal' is also"),
            "ui not a boolean": (lambda r: write(r, "stacks.json", manifest(two)), "ui must be true or false"),
            "bad schema_version": (lambda r: write(r, "stacks.json", manifest(two[:1], 9)), "schema_version is 9; this agent reads 1..1"),
            "empty catalog": (lambda r: write(r, "stacks.json", manifest([])), 'non-empty "stacks"'),
            "escaping file": (lambda r: write(r, "stacks.json", manifest([{**two[0], "file": "tech_stacks/../x.md"}])), "under tech_stacks/"),
            "bad id": (lambda r: write(r, "stacks.json", manifest([{**two[0], "id": "Acme Portal"}])), "id 'Acme Portal' must match"),
            "no title": (lambda r: write(r, "tech_stacks/acme-portal.md", "no heading\n"), "needs a '# ' title"),
            "not JSON": (lambda r: write(r, "stacks.json", "{"), "not valid JSON"),
            "no manifest": (lambda r: (r / "stacks.json").unlink(), "stacks.json is missing"),
            "missing guidance": (lambda r: (r / "node/guidance.md").unlink(), "node/guidance.md is missing"),
            "missing required": (lambda r: (r / "github/copilot-instructions.md").unlink(), "github/copilot-instructions.md is missing"),
            "stamp removed": (lambda r: write(r, "python/ruff.toml", "line-length = 100\n"), "python/ruff.toml must keep"),
            "uninstallable runtime": (lambda r: write(r, "stacks.json", manifest([{**two[0], "runtimes": {"go": "1"}}])), "runtimes.go is not a runtime"),
            "minor, not major": (lambda r: write(r, "stacks.json", manifest([{**two[0], "runtimes": {"node": "26.1"}}])), "must be a major version"),
            "python 2": (lambda r: write(r, "stacks.json", manifest([{**two[0], "runtimes": {"python": "2.7"}}])), "must be a major version"),
            "empty runtimes": (lambda r: write(r, "stacks.json", manifest([{**two[0], "runtimes": {}}])), "non-empty object"),
            "half a sample": (lambda r: write(r, "samples/acme-portal/ci.yml", "x\n"), "has ci.yml alone"),
        }
        for name, (breaker, expected) in breaks.items():
            broken = Path(tmp) / name.replace(" ", "-")
            shutil.copytree(good, broken)
            breaker(broken)
            found = check(broken)
            assert any(expected in p for p in found), (name, found)
        assert "is not a directory" in check(Path(tmp) / "absent")[0]
        # Every problem is named, not just the first.
        many = Path(tmp) / "many"
        shutil.copytree(good, many)
        (many / "node/guidance.md").unlink()
        (many / "python/mypy.ini").unlink()
        assert len(check(many)) == 2, check(many)
        sampled = Path(tmp) / "sampled"
        shutil.copytree(good, sampled)
        for rel in SAMPLE_FILES:
            write(sampled, f"samples/acme-portal/{rel}", "x\n")
        assert check(sampled) == [], "both sample files"
        _demo_runtimes(good, Path(tmp) / "runtimes", write, manifest, two[0])

    _demo_baked_lock()
    fetched = Path(__file__).resolve().parents[1] / "templates"
    if fetched.is_dir():
        assert check(fetched) == [], check(fetched)
    print("templates_check self-check: OK")


if __name__ == "__main__":
    if sys.argv[1:2] == ["--check-baked"]:
        derived = baked_from_lock(json.loads(Path(sys.argv[2]).read_text(encoding="utf-8")))
        same = derived == baked_runtimes()
        print("baked-runtimes.json matches" if same else f"baked-runtimes.json {baked_runtimes()} != lock {derived}")
        sys.exit(0 if same else 1)
    if sys.argv[1:]:
        notes: list[str] = []
        problems = check(Path(sys.argv[1]), notes)
        for note in notes:
            print(f"warning: {note}")
        for problem in problems:
            print(problem)
        print("valid" if not problems else f"{len(problems)} problem(s)")
        sys.exit(1 if problems else 0)
    _demo()
