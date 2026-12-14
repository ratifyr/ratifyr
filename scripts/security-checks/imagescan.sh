#!/usr/bin/env bash
# One image's release checks through the imagescan image (ratifyr/images): the unpacked size budget,
# trivy with this image's accepted findings only, dockle, hadolint (frontend and agent), and the SBOM
# written with the release syft settings. The one place the invocation lives: release.yml and
# scripts/hooks/pre-commit both call it. Budgets, severities and timeouts live in imagescan's policy
# files (/opt/ratifyr/imagescan/policies/<name>.json), nowhere in this repository.
#
# Usage: imagescan.sh <frontend|agent|sandbox> <image-ref> <out-dir>
#   IMAGESCAN  the imagescan image; default: IMAGESCAN_IMAGE in .github/base-images.lock
#   PYTHON     the Python for trivyignore.py; default python3 (on Windows: PYTHON="uv run --no-project python")
#   BADGE      also write <out-dir>/badge-<name>.json, the result as a shields.io badge (imagescan scan
#              --badge), when the imagescan image knows --badge; unset = no badge
# Writes <out-dir>/sbom-<name>.spdx.json and <out-dir>/imagescan-<name>.md (printed too).
# Exit: imagescan's -- 0 every check passed, 1 a gating check failed, 2 a check could not run.
set -euo pipefail

name="$1" image="$2" out="$3"
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
imagescan="${IMAGESCAN:-$(grep -E '^IMAGESCAN_IMAGE=' "$root/.github/base-images.lock" | cut -d= -f2-)}"
mkdir -p "$out"
out="$(cd "$out" && pwd)"

# Only this image's .trivyignore.yaml entries, each pinned to the paths it was judged at: a sandbox
# exception never hides the same CVE in the agent or the frontend.
# shellcheck disable=SC2086 # PYTHON may be a command with arguments
${PYTHON:-python3} "$root/scripts/trivyignore.py" for-image "$name" --out "$out/trivyignore-$name.yaml"

case "$name" in
  frontend) dockerfile=(--dockerfile /src/Dockerfile) ;;
  agent) dockerfile=(--dockerfile /src/agent/Dockerfile) ;;
  # The sandbox Dockerfile's Python heredoc is past hadolint's parser.
  *) dockerfile=() ;;
esac

# Docker Desktop under Git Bash: hand docker Windows paths and keep MSYS from rewriting them.
host_path() { (cd "$1" && pwd -W 2>/dev/null) || echo "$1"; }
export MSYS_NO_PATHCONV=1

# ponytail: an imagescan older than --badge (ratifyr/images, 2026-12-14) writes none; drop the probe once
# the lock's IMAGESCAN_IMAGE has it.
badge=()
if [ -n "${BADGE:-}" ]; then
  usage="$(docker run --rm "$imagescan" scan --help 2>/dev/null || true)"
  if grep -q -- --badge <<< "$usage"; then badge=(--badge "/out/badge-$name.json"); fi
fi

rc=0
docker run --rm --user 0 -v /var/run/docker.sock:/var/run/docker.sock \
  -v "$(host_path "$out")/trivyignore-$name.yaml:/policy/trivyignore-$name.yaml:ro" \
  -v "$(host_path "$root"):/src:ro" -v "$(host_path "$out"):/out" \
  "$imagescan" scan "$image" --policy "/opt/ratifyr/imagescan/policies/$name.json" \
  --sbom "/out/sbom-$name.spdx.json" --format md --out "/out/imagescan-$name.md" \
  ${dockerfile[@]+"${dockerfile[@]}"} ${badge[@]+"${badge[@]}"} || rc=$?
[ -s "$out/imagescan-$name.md" ] && cat "$out/imagescan-$name.md"
exit "$rc"
