#!/usr/bin/env bash
# Production-dependency license gate and THIRD-PARTY-NOTICES.md generator (license-compliance
# segment, step 1). Installs production dependencies only (npm ci --omit=dev, uv sync --no-dev) into
# a scratch tree, builds an SPDX SBOM of it with syft, fails on any package license-policy.json does
# not allow (scripts/license-policy.mjs, after scripts/sbom_licenses.py fills what syft leaves empty), and regenerates THIRD-PARTY-NOTICES.md and
# public/third-party-notices.txt from that SBOM plus the license files the packages ship
# (scripts/repo_licenses.py -> scripts/notices.py). The CI `license` job runs it, then
# `git diff --exit-code` on the two files: a dependency change without regenerated notices fails.
#
# Needs node + npm, uv, syft and python3 on PATH (CI pins them). The output depends on the platform's
# wheels, so regenerate on Linux: CI does, and locally run it in node:22-bookworm with uv and syft
# mounted on PATH.
set -euo pipefail
cd "$(dirname "$0")/.."
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
mkdir -p "$work/tree/agent"
cp package.json package-lock.json "$work/tree/"
cp agent/pyproject.toml agent/uv.lock "$work/tree/agent/"
(cd "$work/tree" && npm ci --omit=dev --ignore-scripts --no-audit --no-fund --loglevel=error)
(cd "$work/tree/agent" && UV_PROJECT_ENVIRONMENT="$work/tree/agent/.venv" uv sync --frozen --no-dev --no-install-project --quiet)
# Installed-package catalogers only: what npm ci / uv sync actually put on disk, read from each
# package's own manifest. The lock-file catalogers would add other platforms' optional packages, and
# the GitHub Actions catalogers pick up workflow files that some packages publish.
syft "dir:$work/tree" --override-default-catalogers "javascript-package-cataloger,python-installed-package-cataloger"   -q -o "spdx-json=$work/sbom.spdx.json"
# syft leaves many Python licenses empty or as LicenseRef-<free text>: fill them from the dist-info.
python3 scripts/sbom_licenses.py "$work/sbom.spdx.json" "$work/tree"
if [ -n "${SBOM_OUT:-}" ]; then cp "$work/sbom.spdx.json" "$SBOM_OUT"; fi  # keep it for inspection
python3 scripts/repo_licenses.py "$work/tree" "$work/licenses"
node scripts/license-policy.mjs "$work/sbom.spdx.json"
python3 scripts/notices.py --sbom "$work/sbom.spdx.json" --licenses "$work/licenses" \
  --preamble docs/third-party-notices-preamble.md --out THIRD-PARTY-NOTICES.md
cp THIRD-PARTY-NOTICES.md public/third-party-notices.txt
