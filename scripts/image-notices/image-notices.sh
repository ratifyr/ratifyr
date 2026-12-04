#!/usr/bin/env bash
# Usage: image-notices.sh <rootfs> <image-name> <preamble.md> <out-dir>
# An image's /licenses/THIRD-PARTY-NOTICES.md and /licenses/LICENSE, generated at build from exactly what
# the image holds. A Dockerfile `notices` stage copies the finished image's filesystem to <rootfs>
# (COPY --from=<image stage> / /rootfs/), runs this, and the final stage copies <out-dir> to /licenses/.
#   1. syft (pinned and sha256-checked from security-checks/versions.sh) catalogs <rootfs> with the image
#      catalogers and .github/syft-image.yaml -- the same view release.yml's SBOM step has of the image.
#   2. sbom_licenses.py fills the licenses syft leaves empty (dist-info metadata, license-policy.json
#      overrides); repo_licenses.py collects the texts the Python and npm packages ship; every
#      /licenses/<tool>/ directory the image already carries (the base's runtime, msodbcsql18, docker,
#      fonts) joins them, and the base's own LICENSE moves to ratifyr-images/.
#   3. notices.py renders <preamble.md> + the component table + verbatim copyright/NOTICE lines + each
#      distinct license text once. ratifyr's own LICENSE is copied, never restated.
# Any failure fails the build: no image ships without its notices, and none with stale ones.
set -euo pipefail
[ $# -eq 4 ] || { echo "usage: $0 <rootfs> <image-name> <preamble.md> <out-dir>" >&2; exit 2; }
rootfs=$1 name=$2 preamble=$3 out=$4
scripts="$(cd "$(dirname "$0")/.." && pwd)"
repo="$(cd "$scripts/.." && pwd)"
# shellcheck source=../security-checks/versions.sh
source "$scripts/security-checks/versions.sh"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
# ponytail: versions.sh pins syft for linux/amd64 only (the only platform the release builds); an arm64
# build adds SYFT_LINUX_ARM64_SHA256 there and a case here.
[ "$(uname -m)" = x86_64 ] || { echo "image-notices: syft is pinned for linux/amd64 only (security-checks/versions.sh)" >&2; exit 1; }
curl -fsSL -o "$work/syft.tgz" "https://github.com/anchore/syft/releases/download/v${SYFT_VERSION}/syft_${SYFT_VERSION}_linux_amd64.tar.gz"
echo "${SYFT_LINUX_AMD64_SHA256}  $work/syft.tgz" | sha256sum -c - >/dev/null
tar -xzf "$work/syft.tgz" -C "$work" syft
"$work/syft" "dir:$rootfs" -c "$repo/.github/syft-image.yaml" --override-default-catalogers image \
  --source-name "$name" -q -o "spdx-json=$work/sbom.spdx.json"
python3 "$scripts/sbom_licenses.py" "$work/sbom.spdx.json" "$rootfs"
mkdir -p "$work/tree/agent" "$work/licenses" "$out"
# The image's package roots, in the layout repo_licenses.py reads: an app's own venv and node_modules
# (agent, frontend), else the system ones a tool image installs into (the sandbox: global npm, and pip
# packages in Python's dist-packages directories).
if [ -d "$rootfs/app/.venv" ]; then
  ln -s "$rootfs/app/.venv" "$work/tree/agent/.venv"
else
  n=0
  for d in "$rootfs"/usr/local/lib/python3*/dist-packages "$rootfs"/usr/lib/python3/dist-packages; do
    [ -d "$d" ] || continue
    n=$((n + 1)) && mkdir -p "$work/tree/agent/.venv/lib/python$n" && ln -s "$d" "$work/tree/agent/.venv/lib/python$n/site-packages"
  done
fi
if [ -d "$rootfs/app/node_modules" ]; then ln -s "$rootfs/app/node_modules" "$work/tree/node_modules"
elif [ -d "$rootfs/usr/lib/node_modules" ]; then ln -s "$rootfs/usr/lib/node_modules" "$work/tree/node_modules"; fi
python3 "$scripts/repo_licenses.py" "$work/tree" "$work/licenses"
for d in "$rootfs"/licenses/*/; do cp -a "$d" "$work/licenses/"; done
if [ -f "$rootfs/licenses/LICENSE" ]; then mkdir -p "$work/licenses/ratifyr-images" && cp "$rootfs/licenses/LICENSE" "$work/licenses/ratifyr-images/LICENSE"; fi
python3 "$scripts/notices.py" --sbom "$work/sbom.spdx.json" --licenses "$work/licenses" --preamble "$preamble" \
  --out "$out/THIRD-PARTY-NOTICES.md"
install -m 0644 "$repo/LICENSE" "$out/LICENSE"  # a data file, whatever mode the build context gave it
echo "image-notices: $name -> $out ($(grep -c '^| ' "$out/THIRD-PARTY-NOTICES.md") table rows)"
