#!/usr/bin/env python3
"""Collect the LICENSE / NOTICE / COPYING files that the repository's production dependencies ship,
into the layout scripts/notices.py reads: <out>/<package>/{LICENSE,NOTICE}. Stdlib only.

  repo_licenses.py <tree> <out>    <tree> holds a production-only node_modules/ and agent/.venv/
  repo_licenses.py --selfcheck

Run by scripts/third-party-notices.sh (the CI `license` job and its stale check).
"""
from __future__ import annotations

import json
import pathlib
import sys
import tempfile

KINDS = {"LICENSE": "LICENSE", "LICENCE": "LICENSE", "COPYING": "LICENSE", "NOTICE": "NOTICE"}


def _kind(name: str) -> str | None:
    """The notice kind (LICENSE or NOTICE) a file name stands for, by its case-insensitive prefix; None
    for any other file."""
    up = name.upper()
    return next((v for k, v in KINDS.items() if up.startswith(k)), None)


def _store(out: pathlib.Path, package: str, files: list[pathlib.Path]) -> None:
    """One directory per package; several files of one kind are concatenated in name order."""
    texts: dict[str, list[str]] = {}
    for f in sorted(files, key=lambda p: p.name):
        kind = _kind(f.name)
        if kind and f.is_file():
            texts.setdefault(kind, []).append(f.read_text(encoding="utf-8", errors="replace").rstrip())
    if not texts:
        return
    d = out / package.replace("/", "+")
    if d.exists():  # the same package at two versions: the first one found speaks for it
        return
    d.mkdir(parents=True)
    for kind, parts in texts.items():
        (d / kind).write_text("\n\n".join(parts) + "\n", encoding="utf-8")


def collect_node(tree: pathlib.Path, out: pathlib.Path) -> int:
    """Copies the license and notice files of every package root under tree/node_modules (scoped packages
    included, nested fixtures skipped) into out; returns how many packages it stored."""
    n = 0
    for manifest in sorted((tree / "node_modules").rglob("package.json")):
        pkg, parent = manifest.parent, manifest.parent.parent
        if not (parent.name == "node_modules" or (parent.name.startswith("@") and parent.parent.name == "node_modules")):
            continue  # a package.json inside a package (fixtures, sub-builds), not a package root
        try:
            name = json.loads(manifest.read_text(encoding="utf-8")).get("name")
        except (json.JSONDecodeError, UnicodeDecodeError):
            continue
        if name:
            _store(out, name, list(pkg.iterdir()))
            n += 1
    return n


def collect_python(tree: pathlib.Path, out: pathlib.Path) -> int:
    """Copies the license and notice files of every installed distribution in agent/.venv into out, keyed
    by the lower-cased distribution name; returns how many it stored."""
    n = 0
    for dist in sorted((tree / "agent" / ".venv").glob("lib/python*/site-packages/*.dist-info")):
        meta = (dist / "METADATA").read_text(encoding="utf-8", errors="replace") if (dist / "METADATA").exists() else ""
        name = next((line.split(":", 1)[1].strip() for line in meta.splitlines() if line.startswith("Name:")), None)
        if name:
            _store(out, name.lower(), list(dist.iterdir()) + list((dist / "licenses").rglob("*")))
            n += 1
    return n


def selfcheck() -> None:
    """Builds a tiny node_modules and venv in a temp dir and asserts the collected layout: kinds
    recognised, scoped names kept, several files of one kind joined in name order."""
    with tempfile.TemporaryDirectory() as t:
        tree, out = pathlib.Path(t, "tree"), pathlib.Path(t, "out")
        a = tree / "node_modules" / "@s" / "a"
        a.mkdir(parents=True)
        (a / "package.json").write_text('{"name": "@s/a"}')
        (a / "LICENSE.md").write_text("MIT License\nCopyright (c) 2020 A")
        b = tree / "node_modules" / "b"
        b.mkdir(parents=True)
        (b / "package.json").write_text('{"name": "b"}')
        (b / "NOTICE").write_text("b notice")
        fixture = b / "test" / "fixture"
        fixture.mkdir(parents=True)
        (fixture / "package.json").write_text('{"name": "not-a-package"}')
        dist = tree / "agent" / ".venv" / "lib" / "python3.12" / "site-packages" / "Foo-1.0.dist-info"
        (dist / "licenses").mkdir(parents=True)
        (dist / "METADATA").write_text("Metadata-Version: 2.4\nName: Foo\nVersion: 1.0\n")
        (dist / "licenses" / "LICENSE").write_text("Apache License 2.0")
        assert collect_node(tree, out) == 2 and collect_python(tree, out) == 1
        assert (out / "@s+a" / "LICENSE").read_text().startswith("MIT License")
        assert (out / "b" / "NOTICE").read_text() == "b notice\n" and not (out / "b" / "LICENSE").exists()
        assert not (out / "not-a-package").exists(), "a package.json below a package root is not a package"
        assert (out / "foo" / "LICENSE").read_text() == "Apache License 2.0\n"
    print("repo_licenses self-check: ok")


def main() -> int:
    """The CLI: --selfcheck, or collect from tree into out and print the counts; returns 2 on wrong
    arguments, else 0."""
    if sys.argv[1:] == ["--selfcheck"]:
        selfcheck()
        return 0
    if len(sys.argv) != 3:
        print(__doc__, file=sys.stderr)
        return 2
    tree, out = pathlib.Path(sys.argv[1]), pathlib.Path(sys.argv[2])
    out.mkdir(parents=True, exist_ok=True)
    print(f"repo_licenses: {collect_node(tree, out)} npm and {collect_python(tree, out)} python packages scanned -> {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
