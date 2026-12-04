# Release policy

## Versions

ratifyr uses semantic versioning, `vX.Y.Z`:

- **Major** for a breaking change to the state ratifyr keeps in your repository
  (`.ai-dev-workflow/`), to settings, or to the Docker Compose contract (service names, required
  `.env` values, volumes).
- **Minor** for new features that need nothing from you beyond the normal upgrade.
- **Patch** for fixes, security fixes and rebuilds that pick up fixed dependencies.

## Cadence

There is no fixed schedule. A release is cut when there is something worth shipping. A security
fix ships as soon as it is ready, as a new patch release. Images are rebuilt only for a release;
there are no scheduled rebuilds of a published version.

## Support window

Only the newest release receives fixes. Upgrade to get them; see [SECURITY.md](../SECURITY.md).

## What a release contains

*From 0.1.0 (coming).* Each `v*` tag builds the frontend, agent and sandbox images from the tagged
commit and its tool lockfile, scans them, signs them, and publishes them to ghcr.io and Docker Hub.
Release tags are immutable and are never deleted. `:latest` moves only when a release is tagged.
Images are amd64 only.

## How a release is made

`.github/workflows/release.yml` runs on a `v*` tag, in this order:

1. **Gate.** The tagged commit must already be on `main`, the tag must be `vX.Y.Z` or
   `vX.Y.Z-rcN`, an annotated tag whose signature GitHub verified, every base image in
   `.github/base-images.lock` must be pinned to a published digest, and every accepted finding in
   `.trivyignore.yaml` must be unexpired, not drifted and rendered into SECURITY.md.
2. **Build and test** each image from the lock: L0/L1 selftests, then the `imagescan` image (pinned in
   `.github/base-images.lock`) under that image's policy file -- the size budget (frontend 300 MB,
   agent 350 MB, sandbox 8000 MB unpacked), trivy with the image's own accepted findings, dockle,
   hadolint (frontend and agent) and the SBOM -- then grype (advisory) and the license policy over that
   SBOM. The candidate is pushed under its commit sha; no version tag moves.
3. **L2**: two full headless runs on the candidate sandbox, one Node stack and one .NET stack, on the
   self-hosted runner, must reach merge-ready. One retry, then a person owns it; L2 runs only for
   release tags.
4. **Sources**: the exact source of every copyleft component is fetched and pushed as
   `ratifyr-sources`; a missing archive stops the release.
5. **Attest and sign** each candidate digest: SLSA Build L2 provenance, SBOM, OpenVEX, cosign.
6. **Promote**, in the `release` environment: a reviewer other than the person who pushed the tag
   approves ("Prevent self-review"), docker scout gates each digest, then the same digests get
   `:vX.Y.Z` (and `:latest` for a final release) on ghcr and Docker Hub. Nothing is rebuilt.

Only the release role creates `v*` tags (a tag ruleset: signed, never moved, never deleted), and the
`release` environment accepts deployments from `v*` tags only. The exact settings are in
`docs/superpowers/measurements/2026-11-21-phase8-rulesets.md`.

## Upgrade and rollback

[SELF_HOSTING.md](../SELF_HOSTING.md) has the upgrade steps. Before upgrading, back up the
database, the agent's data volume and `.env`, and run `scripts/check-revoked.sh` on the new images
(it reads the signed `revoked.json` on the `badges` branch).

To roll back, pin the previous digests in `.env` and restart:

```sh
# in .env
AIDW_FRONTEND_IMAGE=ghcr.io/ratifyr/ratifyr-frontend@sha256:<previous digest>
AIDW_AGENT_IMAGE=ghcr.io/ratifyr/ratifyr-agent@sha256:<previous digest>
```

```sh
docker compose up -d
```

Migrations only move forward. If the upgrade applied one that drops data, restore the pre-upgrade
backup as well.

## Registry retention

- `v*` images are never deleted while they are offered.
- The `ratifyr-sources:<tag>` artifact, which holds the exact source of every copyleft component in
  that release, is never deleted while any `v*` image is offered. *Coming in 0.1.0.*
- Daily `:YYYY.MM.DD` tags older than 30 days are deleted, unless a ratifyr lockfile references
  them.
- `tree-*` and commit-sha tags older than 90 days are deleted.
