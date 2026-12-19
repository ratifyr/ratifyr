# The pinned versions of the tools this repository's own CI runs directly. Sourced by gitleaks.sh,
# .github/workflows/ci.yml and release.yml, and scripts/image-notices/image-notices.sh -- bump a tool
# here and every caller picks it up. Never reference these images/tags anywhere else. Release image
# checks (size budget, trivy, dockle, hadolint) run in the imagescan image under its own policy files
# (scripts/security-checks/imagescan.sh), so their versions, severities, timeouts and budgets live in
# ratifyr/images, not here.
GITLEAKS_IMAGE="zricethezav/gitleaks:v8.24.3@sha256:e1b35e12a8c6fa8901f060459cfb6b2fc4c484d3afbe3b029733a3bbfab07055"
# semgrep is a pip package, not an image: ci.yml installs exactly this version (pipx).
# renovate: datasource=pypi depName=semgrep
SEMGREP_VERSION="1.185.0"
# syft is a release tarball in the CI license job (scripts/third-party-notices.sh needs it on PATH):
# version + the sha256 of syft_<v>_linux_amd64.tar.gz from the release checksums file. Keep it equal to
# the sandbox image's ARG SYFT_VERSION.
# renovate: datasource=github-releases depName=anchore/syft extractVersion=^v(?<version>.*)$
SYFT_VERSION="1.51.1"
SYFT_LINUX_AMD64_SHA256="8fcb33017a0dc1058298c923c436d19dfa68ae93968e0b423248542e3afb9fc3"

# ci.yml's sast / quality / oss jobs. Equal to the sandbox Dockerfile's ARGs (and ratifyr/images'
# tools.lock.json) so CI measures with the scanners the Code Health scan uses. renovate.json5's regex
# manager reads the `# renovate:` comment above each line; a bumped sha256 is filled in by hand (the
# checksum check fails the PR until it is).
# renovate: datasource=pypi depName=bandit
BANDIT_VERSION="1.9.4"
# renovate: datasource=pypi depName=lizard
LIZARD_VERSION="1.26.1"
# renovate: datasource=npm depName=jscpd
JSCPD_VERSION="5.1.1"
# renovate: datasource=npm depName=knip
KNIP_VERSION="6.45.1"
# renovate: datasource=github-releases depName=google/osv-scanner extractVersion=^v(?<version>.*)$
OSV_SCANNER_VERSION="2.0.2"
OSV_SCANNER_LINUX_AMD64_SHA256="3abcfd7126c453a00421487e721b296e0cb68085bd431d6cef60872774170fc8"

# grype: a second opinion in release.yml, advisory (never fails the release).
# renovate: datasource=docker depName=anchore/grype
GRYPE_IMAGE="anchore/grype:v0.121.3@sha256:13113eeceab017260370cf540e1d25442c59665fd07d1b09b66d63bb0c282887"
