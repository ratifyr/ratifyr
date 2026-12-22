#!/usr/bin/env python3
"""Accepted image-scan findings, kept in .trivyignore.yaml (design §G). The file is JSON, which is
valid YAML: trivy reads it as its YAML ignore format and this script needs only the stdlib.

Each entry: id, package (the component that carries it), paths and/or purls (where it was judged:
the file paths trivy reports for it -- a binary, a dist-info directory -- or package URLs; trivy honours
the entry only there, so an accepted CVE in one binary never hides the same CVE in another), statement
(why it is accepted), judged_against (every tool that carries it: {tool, version, pin}, pin =
"<file>:<VAR>" where that version is pinned in this repository -- VAR=value / ARG VAR=value in a text
file, or a dotted key path in a .json file (ratifyr/images: "tools.lock.json:tools.trivy.version");
for a component copied from a ratifyr/images image, the image's digest in .github/base-images.lock,
with the tool's own version as tool_version), judged_on (YYYY-MM-DD), expired_at (RFC 3339, at most 90
days after judged_on). Optional: images (which release images carry it, by name; default all),
vex_status ("affected", the default, or "not_affected" with an OpenVEX "justification").
Shared byte-for-byte with ratifyr/images (scripts/shared-scripts.sha256): IMAGES names both
repositories' release images.

  trivyignore.py check                    schema, expiry, drift (the pin moved past `version`)
  trivyignore.py render [--check]         SECURITY.md's table between the markers (--check: exit 1 if stale)
  trivyignore.py for-image NAME --out FILE   the ignore file trivy scans NAME with: only NAME's entries
  trivyignore.py vex --image NAME --product REF... [--id URI] [--out FILE]   OpenVEX 0.2.0 for one image
  trivyignore.py --selftest

trivy stops honouring an entry the moment its expired_at passes, so an expired entry fails the image
scan again; `check` fails earlier, on the expiry itself and on drift, so a human re-judges it.
"""
from __future__ import annotations

import datetime as dt
import json
import pathlib
import re
import sys
import tempfile

ROOT = pathlib.Path(__file__).resolve().parents[1]
MAX_DAYS = 90
START, END = "<!-- trivyignore:start -->", "<!-- trivyignore:end -->"
REQUIRED = ("id", "package", "statement", "judged_on", "expired_at")
IMAGES = ("frontend", "agent", "sandbox",  # ratifyr
          "base", "base-python", "base-node", "toolchain", "scanbase", "codescan", "imagescan", "appscan")  # ratifyr/images
JUSTIFICATIONS = {"component_not_present", "vulnerable_code_not_present", "vulnerable_code_not_in_execute_path",
                  "vulnerable_code_cannot_be_controlled_by_adversary", "inline_mitigations_already_exist"}


def load(root: pathlib.Path) -> list[dict]:
    """The accepted-findings list from the root's .trivyignore.yaml (JSON, which YAML parsers read too)."""
    return json.loads((root / ".trivyignore.yaml").read_text(encoding="utf-8"))["vulnerabilities"]


def _expiry(entry: dict) -> dt.date:
    """An entry's expiry as a UTC date."""
    return dt.datetime.fromisoformat(entry["expired_at"].replace("Z", "+00:00")).date()


def pinned(root: pathlib.Path, pin: str) -> str | None:
    """The version a `<file>:<VAR>` pin holds today (VAR=value, ARG VAR=value, export VAR=value; in a
    .json file VAR is a dotted key path to a string)."""
    path, _, var = pin.rpartition(":")
    try:
        text = (root / path).read_text(encoding="utf-8")
    except OSError:
        return None
    if path.endswith(".json"):
        node = json.loads(text)
        for key in var.split("."):
            if isinstance(node, list) and key.isdigit() and int(key) < len(node):
                node = node[int(key)]
            else:
                node = node.get(key) if isinstance(node, dict) else None
        return node if isinstance(node, str) else None
    m = re.search(rf"^\s*(?:ARG\s+|export\s+)?{re.escape(var)}=[\"']?([^\"'\s#]+)", text, re.M)
    return m.group(1) if m else None


def _missing_fields(e: dict) -> list[str]:
    """The required fields this entry lacks or leaves blank, judged_against included: that one must
    be a non-empty list of {tool, version, pin} mappings, each a non-empty string."""
    missing = [k for k in REQUIRED if not isinstance(e.get(k), str) or not e[k].strip()]
    tools = e.get("judged_against")
    if not isinstance(tools, list) or not tools or not all(
            isinstance(j, dict) and all(isinstance(j.get(k), str) and j[k] for k in ("tool", "version", "pin")) for j in tools):
        missing.append("judged_against")
    return missing


def problems(root: pathlib.Path, today: dt.date) -> list[str]:
    """Every reason the ignore file is not acceptable today: missing fields, an expired or over-long expiry, no
    paths or purls, a duplicate id, or a judged-against pin that no longer names the version. Empty when it is
    fine."""
    found: list[str] = []
    seen: set[str] = set()
    for e in load(root):
        name = e.get("id", "?")
        missing = _missing_fields(e)
        tools = e.get("judged_against")
        if missing:
            found.append(f"{name}: missing {', '.join(missing)}")
            continue
        if name in seen:
            found.append(f"{name}: listed twice")
        seen.add(name)
        try:
            judged, expires = dt.date.fromisoformat(e["judged_on"]), _expiry(e)
        except ValueError as exc:
            found.append(f"{name}: bad date ({exc})")
            continue
        if (expires - judged).days > MAX_DAYS:
            found.append(f"{name}: expires {expires}, more than {MAX_DAYS} days after it was judged ({judged})")
        if expires <= today:
            found.append(f"{name}: expired on {expires}; re-judge it or remove it")
        found += [f"{name}: {p}" for p in _scope_problems(e) + _pin_problems(root, tools)]
    return found


def _scope_problems(e: dict) -> list[str]:
    """Where the entry applies (images, paths/purls) and how it is stated (vex_status)."""
    found: list[str] = []
    if not set(e.get("images", IMAGES)) <= set(IMAGES):
        found.append(f"images must be among {', '.join(IMAGES)}")
    where = [w for key in ("paths", "purls") for w in (e.get(key) or [])]
    if not where or not all(isinstance(w, str) and w.strip() for w in where):
        found.append("needs paths or purls pinning it to the component it was judged against")
    status = e.get("vex_status", "affected")
    if status not in ("affected", "not_affected"):
        found.append("vex_status must be affected or not_affected")
    if status == "not_affected" and e.get("justification") not in JUSTIFICATIONS:
        found.append(f"not_affected needs an OpenVEX justification ({', '.join(sorted(JUSTIFICATIONS))})")
    return found


def _pin_problems(root: pathlib.Path, tools: list[dict]) -> list[str]:
    """Drift: every pin still holds the version the entry was judged against."""
    found: list[str] = []
    for j in tools:
        now = pinned(root, j["pin"])
        if now is None:
            found.append(f"pin {j['pin']} names no version in this repository")
        elif now != j["version"]:
            found.append(f"drift -- {j['tool']} is pinned at {now} ({j['pin']}), the entry was judged against "
                         f"{j['version']}; re-scan and re-judge or remove it")
    return found


def table(entries: list[dict]) -> str:
    """The SECURITY.md Markdown table of accepted findings, sorted by component then id."""
    rows = ["| Finding | Component | Reason | Judged against | Expires |", "|---|---|---|---|---|"]
    for e in sorted(entries, key=lambda e: (e["package"], e["id"])):
        reason = e["statement"].replace("|", "\\|").replace("\n", " ")
        against = ", ".join(f"{j['tool']} {j.get('tool_version') or j['version']}" for j in e["judged_against"])
        rows.append(f"| {e['id']} | {e['package']} | {reason} | {against} | {_expiry(e)} |")
    return "\n".join(rows)


def rendered(root: pathlib.Path, doc: str) -> str:
    """SECURITY.md text with the block between the START and END markers replaced by the current table; exits
    when the markers are missing."""
    head, sep, rest = doc.partition(START)
    _, sep2, tail = rest.partition(END)
    if not (sep and sep2):
        raise SystemExit(f"SECURITY.md has no {START} ... {END} block")
    return f"{head}{START}\n{table(load(root))}\n{END}{tail}"


def for_image(entries: list[dict], image: str) -> dict:
    """The ignore file trivy scans `image` with: that image's entries only, in trivy's YAML ignore
    format (id, paths/purls, statement, expired_at) -- a sandbox-only entry never reaches an agent scan."""
    keep = ("id", "paths", "purls", "statement", "expired_at")
    return {"vulnerabilities": [{k: e[k] for k in keep if e.get(k)} for e in entries if image in e.get("images", IMAGES)]}


def vex(entries: list[dict], products: list[str], doc_id: str, now: str, image: str | None = None) -> dict:
    """An OpenVEX document with one statement per accepted finding (only those for `image` when given), status
    affected or not_affected with its justification."""
    statements = []
    for e in entries:
        if image and image not in e.get("images", IMAGES):
            continue
        s = {"vulnerability": {"name": e["id"]}, "products": [{"@id": p} for p in products], "timestamp": now,
             "status": e.get("vex_status", "affected")}
        if s["status"] == "not_affected":
            s["justification"], s["impact_statement"] = e["justification"], e["statement"]
        else:
            s["action_statement"] = f"{e['statement']} Accepted until {_expiry(e)}; re-judged at every release."
        statements.append(s)
    return {"@context": "https://openvex.dev/ns/v0.2.0", "@id": doc_id, "author": "Bancroftway Systems",
            "timestamp": now, "version": 1, "statements": statements}


def _selftest() -> None:
    """Self-check: check, render, vex and for-image on a temporary root, including an expired entry, a missing
    pin, a sandbox-only entry and a JSON dotted-path pin."""
    with tempfile.TemporaryDirectory() as tmp:
        root = pathlib.Path(tmp)
        (root / "Dockerfile").write_text("ARG OSV_SCANNER_VERSION=2.0.2\n", encoding="utf-8")
        entry = {"id": "CVE-2026-1", "package": "osv-scanner (Go stdlib)", "statement": "No fixed release yet.",
                 "paths": ["opt/ratifyr/tools/osv-scanner/bin/osv-scanner"],
                 "judged_against": [{"tool": "osv-scanner", "version": "2.0.2", "pin": "Dockerfile:OSV_SCANNER_VERSION"}],
                 "judged_on": "2026-11-21", "expired_at": "2027-02-19T00:00:00Z"}
        def write(*es: dict) -> None:
            """Writes the given entries as the temporary root's ignore file."""
            (root / ".trivyignore.yaml").write_text(json.dumps({"vulnerabilities": list(es)}), encoding="utf-8")
        today = dt.date(2026, 11, 21)
        write(entry)
        assert problems(root, today) == [], problems(root, today)
        assert any("expired on" in p for p in problems(root, dt.date(2027, 2, 19)))
        write({**entry, "expired_at": "2027-02-20T00:00:00Z"})
        assert any("more than 90 days" in p for p in problems(root, today))
        write(entry, entry)
        assert any("listed twice" in p for p in problems(root, today))
        write({**entry, "statement": ""})
        assert any("missing statement" in p for p in problems(root, today))
        write({**entry, "vex_status": "not_affected"})
        assert any("justification" in p for p in problems(root, today))
        write(entry)
        (root / "Dockerfile").write_text("ARG OSV_SCANNER_VERSION=2.5.1\n", encoding="utf-8")
        assert any("drift" in p and "2.5.1" in p for p in problems(root, today))
        write({**entry, "judged_against": [{"tool": "x", "version": "1", "pin": "Dockerfile:NO_SUCH"}]})
        assert any("names no version" in p for p in problems(root, today))
        write({**entry, "judged_against": []})
        assert any("missing judged_against" in p for p in problems(root, today))
        write(entry)
        doc = f"# S\n\n{START}\nold\n{END}\n\nafter\n"
        new = rendered(root, doc)
        assert "| CVE-2026-1 | osv-scanner (Go stdlib) |" in new and new.endswith(f"{END}\n\nafter\n") and "old" not in new
        _selftest_vex_images_and_pins(entry, new, root, today, write)
    print("trivyignore self-check: ok")


def _selftest_vex_images_and_pins(entry, new, root, today, write) -> None:
    """Self-check, continued from _selftest: render is idempotent, the VEX statements (affected and
    not_affected, per image), the images and paths-or-purls rules, the per-image ignore files, and a
    codescan-pinned judgment drifting when the digest moves."""
    assert rendered(root, new) == new, "render is idempotent"
    v = vex(load(root), ["pkg:oci/ratifyr-sandbox@sha256%3Aab"], "urn:x", "2026-11-21T00:00:00Z")
    st = v["statements"][0]
    assert v["@context"].endswith("v0.2.0") and st["status"] == "affected" and "2027-02-19" in st["action_statement"]
    write({**entry, "vex_status": "not_affected", "justification": "vulnerable_code_not_in_execute_path"})
    st = vex(load(root), ["p"], "urn:x", "t")["statements"][0]
    assert st["justification"] == "vulnerable_code_not_in_execute_path" and "action_statement" not in st
    write({**entry, "images": ["sandbox"]})
    assert len(vex(load(root), ["p"], "urn:x", "t", "sandbox")["statements"]) == 1
    assert vex(load(root), ["p"], "urn:x", "t", "frontend")["statements"] == [], "only the images that carry it"
    write({**entry, "images": ["desktop"]})
    assert any("images must be" in p for p in problems(root, today))
    (root / "Dockerfile").write_text("ARG OSV_SCANNER_VERSION=2.0.2\n", encoding="utf-8")
    write({k: v for k, v in entry.items() if k != "paths"})
    assert any("needs paths or purls" in p for p in problems(root, today))
    write({**entry, "paths": [""]})
    assert any("needs paths or purls" in p for p in problems(root, today))
    write({**{k: v for k, v in entry.items() if k != "paths"}, "purls": ["pkg:deb/ubuntu/linux-libc-dev"]})
    assert problems(root, today) == [], problems(root, today)
    # A sandbox-only entry never reaches the agent's or the frontend's ignore file; one for every
    # image reaches all three; only trivy's own keys are written.
    write({**entry, "images": ["sandbox"]}, {**entry, "id": "CVE-2026-2"})
    sandbox, agent = for_image(load(root), "sandbox"), for_image(load(root), "agent")
    assert [v["id"] for v in sandbox["vulnerabilities"]] == ["CVE-2026-1", "CVE-2026-2"], sandbox
    assert [v["id"] for v in agent["vulnerabilities"]] == ["CVE-2026-2"], agent
    assert set(agent["vulnerabilities"][0]) == {"id", "paths", "statement", "expired_at"}, agent
    # A component copied from an images-repo image is pinned by that image's digest.
    (root / "base-images.lock").write_text("CODESCAN_IMAGE=ghcr.io/ratifyr/codescan@sha256:" + "0" * 64 + "\n", encoding="utf-8")
    ref = "ghcr.io/ratifyr/codescan@sha256:" + "0" * 64
    write({**entry, "judged_against": [{"tool": "osv-scanner", "tool_version": "2.7.1", "version": ref,
                                        "pin": "base-images.lock:CODESCAN_IMAGE"}]})
    assert problems(root, today) == [], problems(root, today)
    assert "osv-scanner 2.7.1" in table(load(root))
    (root / "base-images.lock").write_text("CODESCAN_IMAGE=ghcr.io/ratifyr/codescan@sha256:" + "1" * 64 + "\n", encoding="utf-8")
    assert any("drift" in p for p in problems(root, today)), "a new codescan digest needs a re-judge"
    _selftest_json_pin(root, entry, today)


def _selftest_json_pin(root: pathlib.Path, entry: dict, today: dt.date) -> None:
    """ratifyr/images pins a tool by a dotted key path in tools.lock.json; entries are per image there too."""
    def write(e: dict) -> None:
        """Writes one entry as the temporary root's ignore file."""
        (root / ".trivyignore.yaml").write_text(json.dumps({"vulnerabilities": [e]}), encoding="utf-8")

    (root / "tools.lock.json").write_text(json.dumps({"tools": {"gitleaks": {"version": "8.30.1"}}}), encoding="utf-8")
    write({**entry, "images": ["codescan"],
           "judged_against": [{"tool": "gitleaks", "version": "8.30.1", "pin": "tools.lock.json:tools.gitleaks.version"}]})
    assert problems(root, today) == [], problems(root, today)
    assert [v["id"] for v in for_image(load(root), "codescan")["vulnerabilities"]] == ["CVE-2026-1"]
    assert for_image(load(root), "toolchain")["vulnerabilities"] == [], "a codescan-only entry stays out of toolchain"
    (root / "tools.lock.json").write_text(json.dumps({"tools": {"gitleaks": {"version": "8.31.0"}}}), encoding="utf-8")
    assert any("drift" in p and "8.31.0" in p for p in problems(root, today))
    write({**entry, "judged_against": [{"tool": "x", "version": "1", "pin": "tools.lock.json:tools.nope.version"}]})
    assert any("names no version" in p for p in problems(root, today))
    (root / "tools.lock.json").write_text(json.dumps({"sdks": {"python": [{"version": "3.15.2"}]}}), encoding="utf-8")
    assert pinned(root, "tools.lock.json:sdks.python.0.version") == "3.15.2", "a list element by index"
    assert pinned(root, "tools.lock.json:sdks.python.1.version") is None


def _cmd_render(argv: list[str]) -> int:
    """`render [--check]`: rewrites SECURITY.md's accepted-findings table, or with --check only
    reports whether it is stale (exit 1) or current (exit 0)."""
    path = ROOT / "SECURITY.md"
    doc = path.read_text(encoding="utf-8")
    new = rendered(ROOT, doc)
    if "--check" in argv:
        if new != doc:
            print("::error file=SECURITY.md::the accepted-findings table is stale: run python3 scripts/trivyignore.py render")
            return 1
        print("trivyignore: SECURITY.md table is current")
        return 0
    path.write_text(new, encoding="utf-8", newline="")
    return 0


def _cmd_vex(argv: list[str]) -> int:
    """`vex [--product P]... [--id URL] [--image NAME] [--out FILE]`: writes the OpenVEX document
    for the accepted findings to FILE, or to stdout without --out."""
    products = [argv[i + 1] for i, a in enumerate(argv) if a == "--product"]
    doc_id = argv[argv.index("--id") + 1] if "--id" in argv else "https://github.com/ratifyr/ratifyr/vex"
    now = dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    image = argv[argv.index("--image") + 1] if "--image" in argv else None
    out = json.dumps(vex(load(ROOT), products, doc_id, now, image), indent=2) + "\n"
    if "--out" in argv:
        pathlib.Path(argv[argv.index("--out") + 1]).write_text(out, encoding="utf-8")
    else:
        sys.stdout.write(out)
    return 0


def main(argv: list[str]) -> int:
    """CLI: check (default), render [--check], vex, for-image NAME, or --selftest; returns the exit code."""
    if argv[:1] == ["--selftest"]:
        _selftest()
        return 0
    cmd = argv[0] if argv else "check"
    if cmd == "check":
        found = problems(ROOT, dt.datetime.now(dt.timezone.utc).date())
        for p in found:
            print(f"::error file=.trivyignore.yaml::{p}")
        print(f"trivyignore: {len(load(ROOT))} accepted findings, {len(found)} problems")
        return 1 if found else 0
    if cmd == "render":
        return _cmd_render(argv)
    if cmd == "for-image":
        out = json.dumps(for_image(load(ROOT), argv[1]), indent=2) + "\n"
        pathlib.Path(argv[argv.index("--out") + 1]).write_text(out, encoding="utf-8")
        return 0
    if cmd == "vex":
        return _cmd_vex(argv)
    print(__doc__)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
