#!/usr/bin/env bash
# Usage: scripts/image-license-gate.sh <image> <sbom.spdx.json>
# The release pipeline's license step: judge an image's SPDX SBOM against license-policy.json.
#   0. A missing <sbom.spdx.json> is built first with syft (on PATH, or SYFT=<command>) and
#      .github/syft-image.yaml -- the settings imagescan uses for the release SBOM (packages and licenses,
#      no per-file records: syft's defaults ran out of memory on the sandbox).
#   1. Go modules syft lists from a compiled binary's build info carry no license (a binary has none
#      to read), so they are not judged here; their licenses come from the tool's own source at the
#      pinned tag (the per-tool notices step in lock-bump.yml). The count is printed.
#   2. Python packages syft leaves at NOASSERTION get their license from the image's own *.dist-info
#      metadata (scripts/sbom_licenses.py, shared with ai-dev-workflow); only those directories are
#      extracted from the image.
#   3. scripts/license-policy.mjs (shared) fails any package the policy does not allow, by name.
# Needs docker, GNU tar, python3 and node on PATH (PYTHON overrides python3). The SBOM is not modified;
# SBOM_OUT=<file> keeps the judged copy (release.yml's sources job reads its filled licenses).
# Shared byte-for-byte with ratifyr/images (scripts/shared-scripts.sha256 in both repositories): change
# both copies together.
set -euo pipefail
[ $# -eq 2 ] || { echo "usage: $0 <image> <sbom.spdx.json>" >&2; exit 2; }
image=$1 sbom=$2
here="$(cd "$(dirname "$0")" && pwd)"
# PYTHON may be a command with arguments (`uv run --no-project python`): split into an array, never
# word-split by the shell at each use.
read -ra py <<< "${PYTHON:-python3}"
work="$(mktemp -d)"
cid=""
trap '[ -n "$cid" ] && { docker rm "$cid" >/dev/null 2>&1 || true; }; rm -rf "$work"' EXIT
mkdir -p "$work/fs"
if [ ! -s "$sbom" ]; then
  ${SYFT:-syft} "$image" -c "$here/../.github/syft-image.yaml" -q -o "spdx-json=$sbom"
fi
# The command is never run: a shell-less image without CMD or ENTRYPOINT (the chiselled bases) is
# refused by `docker create` unless one is given.
cid=$(docker create "$image" /none)
# An image without Python packages has no match and tar exits non-zero; that fails closed anyway (a
# Python package left without its metadata keeps NOASSERTION and the gate fails it by name).
docker export "$cid" | tar -x -C "$work/fs" --wildcards --no-same-owner '*.dist-info/*' || true
"${py[@]}" -I - "$sbom" "$work/sbom.spdx.json" "$here/../license-policy.json" <<'EOF'
import json, re, sys
sbom = json.load(open(sys.argv[1], encoding="utf-8"))
policy = json.load(open(sys.argv[3], encoding="utf-8"))
def paths(p):  # the file paths syft names in sourceInfo ("acquired package info from ...: /a, /b")
    return [s.strip() for s in p.get("sourceInfo", "").split(": ", 1)[-1].split(",") if s.strip().startswith("/")]
# Dependencies read out of a compiled binary's build metadata carry no license (the binary has none to
# read): Go modules, and Rust crates from cargo-auditable data in a binary (not a Cargo.lock on disk).
go = {p["SPDXID"] for p in sbom.get("packages", []) if "from go module information" in p.get("sourceInfo", "")}
rust = {p["SPDXID"] for p in sbom.get("packages", []) if "from rust cargo manifest" in p.get("sourceInfo", "")
        and paths(p) and not any(re.search(r"Cargo\.(lock|toml)$", f) for f in paths(p))}
# Components of a vendor distribution redistributed unmodified with the vendor's own license and third-party
# notices (license-policy.json "distributions": the .NET SDK) are judged as that distribution, by path.
dists = {}
for d in policy.get("distributions", []):
    if d["license"] not in policy["permissive"]:
        sys.exit(f"image-license-gate: distribution {d['name']} declares {d['license']}, not a permissive license")
    dists[d["name"]] = {p["SPDXID"] for p in sbom.get("packages", []) if paths(p) and all(f.startswith(d["path_prefix"]) for f in paths(p))}
skip = go | rust | set().union(*dists.values())
sbom["packages"] = [p for p in sbom["packages"] if p["SPDXID"] not in skip]
sbom["relationships"] = [r for r in sbom.get("relationships", []) if r.get("spdxElementId") not in skip and r.get("relatedSpdxElement") not in skip]
json.dump(sbom, open(sys.argv[2], "w", encoding="utf-8"))
print(f"image-license-gate: {len(go)} Go modules and {len(rust)} Rust crates from compiled binaries not judged here (licenses via the per-tool notices)")
for name, ids in dists.items():
    if ids:
        print(f"image-license-gate: {len(ids)} components inside the {name} judged as that distribution (license-policy.json distributions)")
EOF
"${py[@]}" "$here/sbom_licenses.py" "$work/sbom.spdx.json" "$work/fs"
if [ -n "${SBOM_OUT:-}" ]; then cp "$work/sbom.spdx.json" "$SBOM_OUT"; fi
node "$here/license-policy.mjs" "$work/sbom.spdx.json"
