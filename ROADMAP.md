# Roadmap

What we plan after 0.1.0. Dates are added when work is scheduled; until then the order below is
the intended order, not a promise.

## After 0.1.0

- **appscan image.** A standalone MIT image that scans a running app: ZAP, Lighthouse, the
  route probe, the responsive and brand UI probe, and the fake identity provider used for
  signed-in scans. Usable on its own, with its own CLI and GitHub Action, and composed into the
  ratifyr sandbox.
- **Sidecar mode (0.2.0).** The agent runs the scanners as their own containers on the session's
  repository volume instead of inside the sandbox. The sandbox image shrinks by about 4 to 5 GB,
  and CI scanner jobs no longer need the toolchain image.
- **Verified badges (Phase B).** Today a repository's badges are endpoint JSON written by its own
  CI, labelled self-reported. Phase B adds a badge service that verifies a Sigstore attestation of
  the scan result before it renders a badge labelled verified.
- **Sandbox exec broker.** The agent runs every repository command as the sandbox's `agent` user
  directly, with `docker exec --user` and an environment built on the host. That removes the
  sudo-based launcher, so the sandbox can run with `no-new-privileges` and no setuid binary at all.
- **Images for other architectures.** Release images are amd64 only today.
- **SLSA Build L3** for release images, once the generator workflow is verified. Until then the
  claim is SLSA Build L2.
- **Hosted edition.** Bancroftway runs ratifyr for teams that do not want to self-host.

