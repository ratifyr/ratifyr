#!/usr/bin/env python3
"""Fill the licenses syft leaves empty or non-SPDX in the repository's production SBOM, from each
installed Python package's own metadata, before scripts/license-policy.mjs judges it. Stdlib only.

syft reads npm package.json licenses well, but leaves many Python packages at NOASSERTION (PEP 639
`License-Expression` and trove classifiers are not read) and turns free-text names into
`LicenseRef-MIT-License`-style ids. This maps them to SPDX, in this order: License-Expression,
a recognisable `License:` field, the trove classifiers (BSD variant from the license text), then
`license_overrides` in license-policy.json (each with its evidence). Anything still unknown stays
as it was, so the policy gate fails it by name.

It also drops npm "packages" that are not packages: syft reports every package.json on disk, and
many packages ship nested ones (subpath-export stubs like libphonenumber-js/core, test fixtures).
A nested manifest (not at node_modules/<name>/ or node_modules/@scope/<name>/) that declares no
license is a file of its enclosing package, which is listed and licensed in its own right. A nested
manifest WITH a license is kept: that is a vendored copy of another package (next/dist/compiled/*).

  sbom_licenses.py <sbom.spdx.json> <tree>    rewrite the SBOM in place (every *.dist-info under <tree>)
  sbom_licenses.py --selfcheck
"""
from __future__ import annotations

import json
import pathlib
import re
import sys
import tempfile

# Free-text / LicenseRef spellings seen in the wild -> SPDX (keys: lowercased, non-alphanumerics -> "-").
NORMALIZE = {
    "mit": "MIT", "mit-license": "MIT", "the-mit-license": "MIT", "mit-licence": "MIT",
    "apache-2": "Apache-2.0", "apache-2-0": "Apache-2.0", "apache-license-2-0": "Apache-2.0",
    "apache-license-version-2-0": "Apache-2.0", "apache-software-license": "Apache-2.0", "apache": "Apache-2.0",
    "psfl": "PSF-2.0", "psf": "PSF-2.0", "psf-2-0": "PSF-2.0", "python-software-foundation-license": "PSF-2.0",
    "bsd-3-clause": "BSD-3-Clause", "3-clause-bsd-license": "BSD-3-Clause", "new-bsd-license": "BSD-3-Clause",
    "bsd-2-clause": "BSD-2-Clause", "simplified-bsd-license": "BSD-2-Clause",
    "isc": "ISC", "isc-license": "ISC", "mpl-2-0": "MPL-2.0", "unlicense": "Unlicense",
    "mit-license-apache-license-version-2-0": "MIT OR Apache-2.0", "apache-2-0-or-mit": "Apache-2.0 OR MIT",
    "mit-or-apache-2-0": "MIT OR Apache-2.0",
}
CLASSIFIERS = {
    "MIT License": "MIT", "Apache Software License": "Apache-2.0", "ISC License (ISCL)": "ISC",
    "Python Software Foundation License": "PSF-2.0", "Mozilla Public License 2.0 (MPL 2.0)": "MPL-2.0",
    "The Unlicense (Unlicense)": "Unlicense", "BSD License": "BSD",  # variant decided from the text
    "GNU Lesser General Public License v3 (LGPLv3)": "LGPL-3.0-only",
    "GNU Lesser General Public License v2 or later (LGPLv2+)": "LGPL-2.1-or-later",
}
NPM_ROOT_MANIFEST = re.compile(r"/node_modules/(?:@[^/]+/)?[^/@][^/]*/package\.json$")
SPDX_LIKE = re.compile(r"^[A-Za-z0-9.+-]+( (AND|OR|WITH) [A-Za-z0-9.+-]+)*$")


def _key(text: str) -> str:
    """The text lowercased with every run of other characters turned into one hyphen, trimmed: the lookup key
    for NORMALIZE and package names."""
    return re.sub(r"[^a-z0-9]+", "-", text.lower()).strip("-")


def normalize(expr: str) -> str:
    """One expression -> SPDX where it is a known spelling; unknown text is returned unchanged."""
    raw = expr[len("LicenseRef-"):] if expr.startswith("LicenseRef-") else expr
    return NORMALIZE.get(_key(raw), expr)


def _bsd_variant(dist: pathlib.Path) -> str:
    """BSD-3-Clause when the package's license files carry the no-endorsement clause, else BSD-2-Clause."""
    texts = " ".join(p.read_text(encoding="utf-8", errors="replace") for p in dist.rglob("*")
                     if p.is_file() and p.name.upper().startswith(("LICENSE", "LICENCE", "COPYING")))
    # The third clause is the no-endorsement one, worded "Neither the name of ..." or "The names of
    # the contributors may not be used ..."; both say "endorse or promote".
    return "BSD-3-Clause" if re.search(r"endorse\s+or\s+promote", texts, re.I) else "BSD-2-Clause"


def from_metadata(dist: pathlib.Path) -> str | None:
    """The SPDX license a dist-info's METADATA declares: License-Expression, else a short recognisable License
    field, else the license trove classifiers joined with OR; None when none of them says."""
    meta = (dist / "METADATA").read_text(encoding="utf-8", errors="replace") if (dist / "METADATA").exists() else ""
    head = meta.split("\n\n", 1)[0]
    fields = [(k.strip(), v.strip()) for k, _, v in (line.partition(":") for line in head.splitlines()) if v]
    for k, v in fields:
        if k == "License-Expression":
            return v
    licensed = _license_field(fields, dist)
    if licensed is not None:
        return licensed
    return _classifier_licenses(fields, dist)


def _license_field(fields: list[tuple[str, str]], dist: pathlib.Path) -> str | None:
    """The first short License field that is recognisable (a BSD variant, a known spelling, or SPDX-like and
    not UNKNOWN) as SPDX; None when no License field is."""
    for k, v in fields:
        if k == "License" and len(v) < 60:
            if _key(v) in ("bsd", "bsd-license"):
                return _bsd_variant(dist)
            n = normalize(v)
            if n != v or (SPDX_LIKE.match(v) and v.upper() != "UNKNOWN"):
                return n
    return None


def _classifier_licenses(fields: list[tuple[str, str]], dist: pathlib.Path) -> str | None:
    """The license trove classifiers' SPDX ids, deduplicated and joined with OR; None when there are none."""
    found = [CLASSIFIERS[c.split("::")[-1].strip()] for k, c in fields
             if k == "Classifier" and c.startswith("License ::") and c.split("::")[-1].strip() in CLASSIFIERS]
    found = [_bsd_variant(dist) if f == "BSD" else f for f in found]
    return " OR ".join(dict.fromkeys(found)) or None


def dist_infos(tree: pathlib.Path) -> dict[tuple[str, str], pathlib.Path]:
    """Every *.dist-info directory under the tree with a name and version, keyed by (normalised name, version)."""
    out = {}
    # Anywhere in the tree: the repository's agent/.venv, or an image filesystem's venvs and
    # dist-packages (scripts/image-license-gate.sh extracts only the *.dist-info directories).
    for d in (p for p in tree.rglob("*.dist-info") if p.is_dir()):
        meta = (d / "METADATA").read_text(encoding="utf-8", errors="replace") if (d / "METADATA").exists() else ""
        name = re.search(r"^Name:\s*(.+)$", meta, re.M)
        ver = re.search(r"^Version:\s*(.+)$", meta, re.M)
        if name and ver:
            out[(_key(name.group(1)), ver.group(1).strip())] = d
    return out


def _purl(p: dict) -> str:
    """The package's purl from its external references, or an empty string."""
    return next((r.get("referenceLocator", "") for r in p.get("externalRefs", []) if r.get("referenceType") == "purl"), "")


def drop_nested_manifests(sbom: dict) -> list[str]:
    """Remove npm entries whose manifest is not a package root (see the module docstring)."""
    keep, gone = [], set()
    for p in sbom.get("packages", []):
        src = p.get("sourceInfo", "")
        unlicensed = all((p.get(f) or "NOASSERTION") in ("NOASSERTION", "NONE") for f in ("licenseDeclared", "licenseConcluded"))
        if unlicensed and _purl(p).startswith("pkg:npm/") and src.endswith("package.json") and not NPM_ROOT_MANIFEST.search(src):
            gone.add(p.get("SPDXID"))
        else:
            keep.append(p)
    dropped = [f"{p.get('name')}@{p.get('versionInfo')}: nested manifest, part of its enclosing package"
               for p in sbom.get("packages", []) if p.get("SPDXID") in gone]
    sbom["packages"] = keep
    sbom["relationships"] = [r for r in sbom.get("relationships", [])
                             if r.get("spdxElementId") not in gone and r.get("relatedSpdxElement") not in gone]
    return dropped


def _override_matches(o: dict, p: dict, purl: str) -> bool:
    """Whether a license override applies to this package: same name, the purl prefix it pins, and its version
    range (exact, a trailing-star prefix, or any)."""
    version, rng = p.get("versionInfo", ""), o.get("version_range", "*")
    return (o["name"] == p.get("name") and purl.startswith(o.get("purl_prefix", ""))
            and (rng in ("*", version) or (rng.endswith("*") and version.startswith(rng[:-1]))))


def _normalized_expression(current: str) -> str:
    """`current` with each license id in it normalised to SPDX, operators and parentheses kept; NOASSERTION and
    NONE unchanged."""
    new = current
    if current not in ("NOASSERTION", "NONE"):
        new = " ".join(normalize(t) if t not in ("AND", "OR", "WITH", "(", ")") else t for t in current.replace("(", " ( ").replace(")", " ) ").split())
        new = new.replace("( ", "(").replace(" )", ")")
    return new


def _with_override(new: str, p: dict, purl: str, overrides: list[dict]) -> str:
    """The first matching override's license where `new` is no license, unmapped free text (a LicenseRef) or
    the override says replace; else `new`."""
    o = next((o for o in overrides if _override_matches(o, p, purl)), None)
    if o and (new in ("NOASSERTION", "NONE") or "LicenseRef-" in new or o.get("replace")):
        new = o["license"]
    return new


def fill(sbom: dict, tree: pathlib.Path, overrides: list[dict]) -> list[str]:
    """Rewrites each package's license to SPDX: known spellings normalised, a Python package's free text
    replaced from its own metadata, then a matching override where nothing usable is left or the override says
    replace. Returns one line per change."""
    dists = dist_infos(tree)
    changed = []
    for p in sbom.get("packages", []):
        declared = p.get("licenseDeclared") or "NOASSERTION"
        concluded = p.get("licenseConcluded") or "NOASSERTION"
        current = concluded if concluded not in ("NOASSERTION", "NONE") else declared
        purl = _purl(p)
        new = _normalized_expression(current)
        # A Python package whose expression is still free text (LicenseRef-BSD, a hash of the license
        # text, LicenseRef-UNKNOWN) reads its own metadata as if syft had found nothing.
        if purl.startswith("pkg:pypi/") and (new in ("NOASSERTION", "NONE") or "LicenseRef-" in new):
            d = dists.get((_key(p.get("name", "")), p.get("versionInfo", "")))
            new = (from_metadata(d) if d else None) or new
        # An override (each with its evidence) applies where syft found no license, where only free text
        # it could not map is left (a LicenseRef), or where the entry says syft's reading is wrong
        # ("replace": true -- e.g. an archive whose expression unions the texts of components listed
        # separately). "purl_prefix" and "version_range" pin it to one ecosystem and version.
        new = _with_override(new, p, purl, overrides)
        if new != current:
            p["licenseDeclared"], p["licenseConcluded"] = new, "NOASSERTION"
            changed.append(f"{p.get('name')}@{p.get('versionInfo')}: {current} -> {new}")
    return changed


def selfcheck() -> None:
    """Self-check: normalisation, metadata and classifier reading with the BSD variant, pinned and replacing
    overrides, and dropping nested npm manifests with their relationships."""
    assert normalize("LicenseRef-MIT-License") == "MIT" and normalize("LicenseRef-Apache-2") == "Apache-2.0"
    assert normalize("LicenseRef-MIT-License--Apache-License--Version-2.0") == "MIT OR Apache-2.0"
    assert normalize("LicenseRef-Something-Odd") == "LicenseRef-Something-Odd", "unknown text stays, so the gate fails it"
    with tempfile.TemporaryDirectory() as t:
        site = pathlib.Path(t, "agent/.venv/lib/python3.12/site-packages")
        for name, meta, lic in [
            ("a", "License-Expression: Apache-2.0 OR MIT\n", None),
            ("b", "Classifier: License :: OSI Approved :: BSD License\n", "Redistribution ... Neither the name of x may be used to endorse or promote"),
            ("i", "License: BSD License\n", "The names of the contributors may not be used to endorse or promote"),
            ("c", "License: MIT License\n", None),
            ("d", "Summary: nothing\n", None),
            ("f", "License: BSD\n", "Redistribution ... with or without modification"),
            ("g", "License: UNKNOWN\nClassifier: License :: OSI Approved :: MIT License\n", None),
        ]:
            # "c" sits where an image keeps its venv: found the same as the repository's agent/.venv.
            d = (pathlib.Path(t, "opt/x/venv/lib/python3.12/site-packages") if name == "c" else site) / f"{name}-1.0.dist-info"
            d.mkdir(parents=True)
            (d / "METADATA").write_text(f"Metadata-Version: 2.4\nName: {name}\nVersion: 1.0\n{meta}\nbody\n")
            if lic:
                (d / "LICENSE").write_text(lic)
        pkgs = [{"name": n, "versionInfo": "1.0", "licenseDeclared": "NOASSERTION",
                 "externalRefs": [{"referenceType": "purl", "referenceLocator": f"pkg:pypi/{n}@1.0"}]} for n in "abcd"]
        pkgs.append({"name": "e", "versionInfo": "2", "licenseDeclared": "LicenseRef-PSFL", "externalRefs": []})
        # syft's free text for a Python package: the metadata decides, and failing that, it stays.
        for n, lic in [("f", "LicenseRef-BSD"), ("g", "LicenseRef-UNKNOWN"), ("h", "LicenseRef-Odd"), ("i", "LicenseRef-BSD-License")]:
            pkgs.append({"name": n, "versionInfo": "1.0", "licenseDeclared": lic,
                         "externalRefs": [{"referenceType": "purl", "referenceLocator": f"pkg:pypi/{n}@1.0"}]})
        sbom = {"packages": pkgs}
        fill(sbom, pathlib.Path(t), [{"name": "d", "license": "MIT", "evidence": "upstream LICENSE"}])
        got = {p["name"]: p["licenseDeclared"] for p in sbom["packages"]}
        assert got == {"a": "Apache-2.0 OR MIT", "b": "BSD-3-Clause", "c": "MIT", "d": "MIT", "e": "PSF-2.0",
                       "f": "BSD-2-Clause", "g": "MIT", "h": "LicenseRef-Odd", "i": "BSD-3-Clause"}, got
    # Pinned overrides: ecosystem and version must match; free text and "replace" are overridden too.
    jar = lambda n, v, lic, purl=None: {"name": n, "versionInfo": v, "licenseDeclared": lic,
                                        "externalRefs": [{"referenceType": "purl", "referenceLocator": purl or f"pkg:maven/g/{n}@{v}"}]}
    sbom = {"packages": [jar("xom", "1.3.9", "NOASSERTION"), jar("xom", "1.4.0", "NOASSERTION"),
                         jar("xom", "1.3.9", "NOASSERTION", "pkg:npm/xom@1.3.9"), jar("swingx", "1.6", "LicenseRef-Lesser-GPL"),
                         jar("addon", "7", "Apache-2.0 AND LGPL-2.0-only"), jar("kept", "1", "Apache-2.0 AND LGPL-2.0-only")]}
    pin = {"purl_prefix": "pkg:maven/", "evidence": "pom"}
    fill(sbom, pathlib.Path("."), [{"name": "xom", "version_range": "1.3.9", "license": "LGPL-2.1-only", **pin},
                                   {"name": "swingx", "version_range": "1.*", "license": "LGPL-2.1-or-later", **pin},
                                   {"name": "addon", "license": "Apache-2.0", "replace": True, **pin},
                                   {"name": "kept", "license": "MIT", **pin}])
    assert [p["licenseDeclared"] for p in sbom["packages"]] == [
        "LGPL-2.1-only", "NOASSERTION", "NOASSERTION", "LGPL-2.1-or-later", "Apache-2.0", "Apache-2.0 AND LGPL-2.0-only"], sbom
    info = "acquired package info from installed node module manifest file: /node_modules/"
    npm = lambda i, path: {"SPDXID": i, "name": i, "sourceInfo": info + path,
                           "externalRefs": [{"referenceType": "purl", "referenceLocator": f"pkg:npm/{i}"}]}
    sbom = {"packages": [npm("x", "x/package.json"), npm("y", "@s/y/package.json"), npm("x/core", "x/core/package.json"),
                         npm("z", "x/node_modules/z/package.json"), npm("fixture", "x/test/fixture/package.json"),
                         dict(npm("vendored", "x/dist/compiled/vendored/package.json"), licenseDeclared="MIT")],
            "relationships": [{"spdxElementId": "x", "relatedSpdxElement": "x/core"}]}
    assert len(drop_nested_manifests(sbom)) == 2 and [p["name"] for p in sbom["packages"]] == ["x", "y", "z", "vendored"], sbom
    assert sbom["relationships"] == [], "relationships to dropped entries go too"
    print("sbom_licenses self-check: ok")


def main() -> int:
    """--selfcheck runs the self-check; otherwise rewrites the SBOM given in place (nested npm manifests
    dropped, licenses filled from the tree's dist-info and the policy's overrides), printing each change.
    Returns 2 on wrong arguments."""
    if sys.argv[1:] == ["--selfcheck"]:
        selfcheck()
        return 0
    if len(sys.argv) != 3:
        print(__doc__, file=sys.stderr)
        return 2
    sbom_path, tree = pathlib.Path(sys.argv[1]), pathlib.Path(sys.argv[2])
    sbom = json.loads(sbom_path.read_text(encoding="utf-8"))
    policy = json.loads(pathlib.Path(__file__).resolve().parent.parent.joinpath("license-policy.json").read_text(encoding="utf-8"))
    for line in drop_nested_manifests(sbom) + fill(sbom, tree, policy.get("license_overrides", [])):
        print("sbom_licenses:", line)
    sbom_path.write_text(json.dumps(sbom, indent=1), encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main())
