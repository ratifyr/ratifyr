# Security policy

## Supported versions

Only the newest release, `vX.Y.Z`, receives security fixes. A fix ships as a new patch release;
older releases are not patched. [docs/RELEASE-POLICY.md](docs/RELEASE-POLICY.md) explains versions
and upgrades.

## Reporting a vulnerability

Report it privately through GitHub's private vulnerability reporting: open the repository's
**Security** tab and choose **Report a vulnerability**. Please do not open a public issue, pull
request or discussion about it.

We work with you on a fix and publish a GitHub Security Advisory when the fix is released. We ask
that you keep the details private until then, or for 90 days from your report, whichever comes
first. Tell us if you need a different timeline.

In scope: this repository and the images built from it (`ghcr.io/ratifyr/ratifyr-frontend`,
`ghcr.io/ratifyr/ratifyr-agent` and the sandbox image). Generated code in your own repositories
and third-party tools your repository installs are outside it. Before you report a finding about
the sandbox, read [docs/SANDBOX.md](docs/SANDBOX.md) and the first paragraph of
[SELF_HOSTING.md](SELF_HOSTING.md): holding the Docker socket is root on the host by design.

The running-app checks (ZAP, Lighthouse, the route and UI probes) run in a separate container from
ratifyr/images' appscan image, pinned by digest. It shares only the sandbox's network namespace: no
volume, file or Docker socket. It runs with every capability dropped, `no-new-privileges`, a
read-only root filesystem, a tmpfs `/tmp`, memory, CPU and process limits, uid 10001 and Docker's
default seccomp profile. It gets its input (the targets and the test users' saved sessions) on
stdin only, and it is removed after every scan and when a session stops. Chromium's
remote-debugging port inside it is random and closed after each check. Report findings in appscan
itself to ratifyr/images.

## Accepted vulnerabilities

Some scanner findings in the published images are accepted rather than fixed, for example a CVE in
a dependency compiled into a scanner binary whose newest release has not picked up the fix. Each one
is an entry in `.trivyignore.yaml` with a reason, every tool version it was judged against, and an
expiry no more than 90 days out. An expired entry fails the image scan again, and the release
refuses to start while an entry is expired or its tool has moved past the version it was judged
against (`scripts/trivyignore.py check`), until someone re-judges it. The table below is rendered
from that file (`scripts/trivyignore.py render`; the release checks it is current), and each release
publishes the same entries as an OpenVEX document attested beside the SBOM. An entry is `affected`
with its reason as the action statement unless it is marked `not_affected` with a justification;
only `not_affected` entries suppress a finding when you scan with `trivy --vex`.

<!-- trivyignore:start -->
| Finding | Component | Reason | Judged against | Expires |
|---|---|---|---|---|
| CVE-2026-78669 | golang.org/x/net, stdlib in typescript (sandbox) | TypeScript 7.0.2, the newest stable release, ships its Go-native compiler built with Go 1.26.4 and golang.org/x/text 0.38.0; no stable release carries the fixes. It compiles the repository's own sources. | typescript 7.0.2 | 2027-02-20 |
| CVE-2026-56851 | golang.org/x/text in typescript (sandbox) | TypeScript 7.0.2, the newest stable release, ships its Go-native compiler built with Go 1.26.4 and golang.org/x/text 0.38.0; no stable release carries the fixes. It compiles the repository's own sources. | typescript 7.0.2 | 2027-02-20 |
| CVE-2026-56852 | golang.org/x/text in typescript (sandbox) | TypeScript 7.0.2, the newest stable release, ships its Go-native compiler built with Go 1.26.4 and golang.org/x/text 0.38.0; no stable release carries the fixes. It compiles the repository's own sources. | typescript 7.0.2 | 2027-02-20 |
| CVE-2025-47273 | setuptools in the toolchain's CPython builds (sandbox) | trivy reads setuptools 70.3.0 from pip's vendored package list inside the toolchain's uv-managed CPython builds; pip vendors only pkg_resources from it, not the affected setuptools package_index code. | toolchain CPython (pip's vendored list) 3.15.2/3.14.10 | 2027-02-20 |
| CVE-2026-111943 | stdlib in typescript (sandbox) | TypeScript 7.0.2, the newest stable release, ships its Go-native compiler built with Go 1.26.4 and golang.org/x/text 0.38.0; no stable release carries the fixes. It compiles the repository's own sources. | typescript 7.0.2 | 2027-02-20 |
| CVE-2026-33818 | stdlib in typescript (sandbox) | TypeScript 7.0.2, the newest stable release, ships its Go-native compiler built with Go 1.26.4 and golang.org/x/text 0.38.0; no stable release carries the fixes. It compiles the repository's own sources. | typescript 7.0.2 | 2027-02-20 |
| CVE-2026-39822 | stdlib in typescript (sandbox) | TypeScript 7.0.2, the newest stable release, ships its Go-native compiler built with Go 1.26.4 and golang.org/x/text 0.38.0; no stable release carries the fixes. It compiles the repository's own sources. | typescript 7.0.2 | 2027-02-20 |
| CVE-2026-46600 | stdlib in typescript (sandbox) | TypeScript 7.0.2, the newest stable release, ships its Go-native compiler built with Go 1.26.4 and golang.org/x/text 0.38.0; no stable release carries the fixes. It compiles the repository's own sources. | typescript 7.0.2 | 2027-02-20 |
| CVE-2026-56853 | stdlib in typescript (sandbox) | TypeScript 7.0.2, the newest stable release, ships its Go-native compiler built with Go 1.26.4 and golang.org/x/text 0.38.0; no stable release carries the fixes. It compiles the repository's own sources. | typescript 7.0.2 | 2027-02-20 |
| CVE-2026-56858 | stdlib in typescript (sandbox) | TypeScript 7.0.2, the newest stable release, ships its Go-native compiler built with Go 1.26.4 and golang.org/x/text 0.38.0; no stable release carries the fixes. It compiles the repository's own sources. | typescript 7.0.2 | 2027-02-20 |
| CVE-2026-56859 | stdlib in typescript (sandbox) | TypeScript 7.0.2, the newest stable release, ships its Go-native compiler built with Go 1.26.4 and golang.org/x/text 0.38.0; no stable release carries the fixes. It compiles the repository's own sources. | typescript 7.0.2 | 2027-02-20 |
| CVE-2026-56860 | stdlib in typescript (sandbox) | TypeScript 7.0.2, the newest stable release, ships its Go-native compiler built with Go 1.26.4 and golang.org/x/text 0.38.0; no stable release carries the fixes. It compiles the repository's own sources. | typescript 7.0.2 | 2027-02-20 |
| CVE-2026-56862 | stdlib in typescript (sandbox) | TypeScript 7.0.2, the newest stable release, ships its Go-native compiler built with Go 1.26.4 and golang.org/x/text 0.38.0; no stable release carries the fixes. It compiles the repository's own sources. | typescript 7.0.2 | 2027-02-20 |
| CVE-2026-78667 | stdlib in typescript (sandbox) | TypeScript 7.0.2, the newest stable release, ships its Go-native compiler built with Go 1.26.4 and golang.org/x/text 0.38.0; no stable release carries the fixes. It compiles the repository's own sources. | typescript 7.0.2 | 2027-02-20 |
| CVE-2026-97031 | stdlib in typescript (sandbox) | TypeScript 7.0.2, the newest stable release, ships its Go-native compiler built with Go 1.26.4 and golang.org/x/text 0.38.0; no stable release carries the fixes. It compiles the repository's own sources. | typescript 7.0.2 | 2027-02-20 |
| CVE-2026-39821 | stdlib, golang.org/x/net in typescript (sandbox) | TypeScript 7.0.2, the newest stable release, ships its Go-native compiler built with Go 1.26.4 and golang.org/x/text 0.38.0; no stable release carries the fixes. It compiles the repository's own sources. scc 4.1.0 (2026-09-07) is the newest release; it is built with golang.org/x/net 0.56.0, and no release carries the fix. It only counts lines in the repository's own files. | typescript 7.0.2 | 2027-02-20 |
| CVE-2026-140230 | tar bundled in the toolchain's npm (sandbox) | npm 11.21.2, which the toolchain installs into both baked Node versions, bundles tar 7.5.22. Every npm release to date (11.21.3, 12.2.3) bundles the same tar and depends on tar ^7.5.22, while these advisories are fixed only in tar 8.0.0 (CVE-2026-140240: 8.0.2, CVE-2026-140242: 7.5.24); upstream: https://github.com/npm/cli/issues/10404. npm unpacks registry tarballs with it when a session installs a repository's dependencies, which already runs those packages' install scripts in the same sandbox, so a crafted archive gains no more than installing the package does. | npm (toolchain) 11.21.2 | 2027-03-03 |
| CVE-2026-140231 | tar bundled in the toolchain's npm (sandbox) | npm 11.21.2, which the toolchain installs into both baked Node versions, bundles tar 7.5.22. Every npm release to date (11.21.3, 12.2.3) bundles the same tar and depends on tar ^7.5.22, while these advisories are fixed only in tar 8.0.0 (CVE-2026-140240: 8.0.2, CVE-2026-140242: 7.5.24); upstream: https://github.com/npm/cli/issues/10404. npm unpacks registry tarballs with it when a session installs a repository's dependencies, which already runs those packages' install scripts in the same sandbox, so a crafted archive gains no more than installing the package does. | npm (toolchain) 11.21.2 | 2027-03-03 |
| CVE-2026-140234 | tar bundled in the toolchain's npm (sandbox) | npm 11.21.2, which the toolchain installs into both baked Node versions, bundles tar 7.5.22. Every npm release to date (11.21.3, 12.2.3) bundles the same tar and depends on tar ^7.5.22, while these advisories are fixed only in tar 8.0.0 (CVE-2026-140240: 8.0.2, CVE-2026-140242: 7.5.24); upstream: https://github.com/npm/cli/issues/10404. npm unpacks registry tarballs with it when a session installs a repository's dependencies, which already runs those packages' install scripts in the same sandbox, so a crafted archive gains no more than installing the package does. | npm (toolchain) 11.21.2 | 2027-03-03 |
| CVE-2026-140235 | tar bundled in the toolchain's npm (sandbox) | npm 11.21.2, which the toolchain installs into both baked Node versions, bundles tar 7.5.22. Every npm release to date (11.21.3, 12.2.3) bundles the same tar and depends on tar ^7.5.22, while these advisories are fixed only in tar 8.0.0 (CVE-2026-140240: 8.0.2, CVE-2026-140242: 7.5.24); upstream: https://github.com/npm/cli/issues/10404. npm unpacks registry tarballs with it when a session installs a repository's dependencies, which already runs those packages' install scripts in the same sandbox, so a crafted archive gains no more than installing the package does. | npm (toolchain) 11.21.2 | 2027-03-03 |
| CVE-2026-140236 | tar bundled in the toolchain's npm (sandbox) | npm 11.21.2, which the toolchain installs into both baked Node versions, bundles tar 7.5.22. Every npm release to date (11.21.3, 12.2.3) bundles the same tar and depends on tar ^7.5.22, while these advisories are fixed only in tar 8.0.0 (CVE-2026-140240: 8.0.2, CVE-2026-140242: 7.5.24); upstream: https://github.com/npm/cli/issues/10404. npm unpacks registry tarballs with it when a session installs a repository's dependencies, which already runs those packages' install scripts in the same sandbox, so a crafted archive gains no more than installing the package does. | npm (toolchain) 11.21.2 | 2027-03-03 |
| CVE-2026-140238 | tar bundled in the toolchain's npm (sandbox) | npm 11.21.2, which the toolchain installs into both baked Node versions, bundles tar 7.5.22. Every npm release to date (11.21.3, 12.2.3) bundles the same tar and depends on tar ^7.5.22, while these advisories are fixed only in tar 8.0.0 (CVE-2026-140240: 8.0.2, CVE-2026-140242: 7.5.24); upstream: https://github.com/npm/cli/issues/10404. npm unpacks registry tarballs with it when a session installs a repository's dependencies, which already runs those packages' install scripts in the same sandbox, so a crafted archive gains no more than installing the package does. | npm (toolchain) 11.21.2 | 2027-03-03 |
| CVE-2026-140239 | tar bundled in the toolchain's npm (sandbox) | npm 11.21.2, which the toolchain installs into both baked Node versions, bundles tar 7.5.22. Every npm release to date (11.21.3, 12.2.3) bundles the same tar and depends on tar ^7.5.22, while these advisories are fixed only in tar 8.0.0 (CVE-2026-140240: 8.0.2, CVE-2026-140242: 7.5.24); upstream: https://github.com/npm/cli/issues/10404. npm unpacks registry tarballs with it when a session installs a repository's dependencies, which already runs those packages' install scripts in the same sandbox, so a crafted archive gains no more than installing the package does. | npm (toolchain) 11.21.2 | 2027-03-03 |
| CVE-2026-140240 | tar bundled in the toolchain's npm (sandbox) | npm 11.21.2, which the toolchain installs into both baked Node versions, bundles tar 7.5.22. Every npm release to date (11.21.3, 12.2.3) bundles the same tar and depends on tar ^7.5.22, while these advisories are fixed only in tar 8.0.0 (CVE-2026-140240: 8.0.2, CVE-2026-140242: 7.5.24); upstream: https://github.com/npm/cli/issues/10404. npm unpacks registry tarballs with it when a session installs a repository's dependencies, which already runs those packages' install scripts in the same sandbox, so a crafted archive gains no more than installing the package does. | npm (toolchain) 11.21.2 | 2027-03-03 |
| CVE-2026-140241 | tar bundled in the toolchain's npm (sandbox) | npm 11.21.2, which the toolchain installs into both baked Node versions, bundles tar 7.5.22. Every npm release to date (11.21.3, 12.2.3) bundles the same tar and depends on tar ^7.5.22, while these advisories are fixed only in tar 8.0.0 (CVE-2026-140240: 8.0.2, CVE-2026-140242: 7.5.24); upstream: https://github.com/npm/cli/issues/10404. npm unpacks registry tarballs with it when a session installs a repository's dependencies, which already runs those packages' install scripts in the same sandbox, so a crafted archive gains no more than installing the package does. | npm (toolchain) 11.21.2 | 2027-03-03 |
| CVE-2026-140242 | tar bundled in the toolchain's npm (sandbox) | npm 11.21.2, which the toolchain installs into both baked Node versions, bundles tar 7.5.22. Every npm release to date (11.21.3, 12.2.3) bundles the same tar and depends on tar ^7.5.22, while these advisories are fixed only in tar 8.0.0 (CVE-2026-140240: 8.0.2, CVE-2026-140242: 7.5.24); upstream: https://github.com/npm/cli/issues/10404. npm unpacks registry tarballs with it when a session installs a repository's dependencies, which already runs those packages' install scripts in the same sandbox, so a crafted archive gains no more than installing the package does. | npm (toolchain) 11.21.2 | 2027-03-03 |
| CVE-2026-140244 | tar bundled in the toolchain's npm (sandbox) | npm 11.21.2, which the toolchain installs into both baked Node versions, bundles tar 7.5.22. Every npm release to date (11.21.3, 12.2.3) bundles the same tar and depends on tar ^7.5.22, while these advisories are fixed only in tar 8.0.0 (CVE-2026-140240: 8.0.2, CVE-2026-140242: 7.5.24); upstream: https://github.com/npm/cli/issues/10404. npm unpacks registry tarballs with it when a session installs a repository's dependencies, which already runs those packages' install scripts in the same sandbox, so a crafted archive gains no more than installing the package does. | npm (toolchain) 11.21.2 | 2027-03-03 |
| CVE-2026-140245 | tar bundled in the toolchain's npm (sandbox) | npm 11.21.2, which the toolchain installs into both baked Node versions, bundles tar 7.5.22. Every npm release to date (11.21.3, 12.2.3) bundles the same tar and depends on tar ^7.5.22, while these advisories are fixed only in tar 8.0.0 (CVE-2026-140240: 8.0.2, CVE-2026-140242: 7.5.24); upstream: https://github.com/npm/cli/issues/10404. npm unpacks registry tarballs with it when a session installs a repository's dependencies, which already runs those packages' install scripts in the same sandbox, so a crafted archive gains no more than installing the package does. | npm (toolchain) 11.21.2 | 2027-03-03 |
| CVE-2026-140246 | tar bundled in the toolchain's npm (sandbox) | npm 11.21.2, which the toolchain installs into both baked Node versions, bundles tar 7.5.22. Every npm release to date (11.21.3, 12.2.3) bundles the same tar and depends on tar ^7.5.22, while these advisories are fixed only in tar 8.0.0 (CVE-2026-140240: 8.0.2, CVE-2026-140242: 7.5.24); upstream: https://github.com/npm/cli/issues/10404. npm unpacks registry tarballs with it when a session installs a repository's dependencies, which already runs those packages' install scripts in the same sandbox, so a crafted archive gains no more than installing the package does. | npm (toolchain) 11.21.2 | 2027-03-03 |
| CVE-2026-140247 | tar bundled in the toolchain's npm (sandbox) | npm 11.21.2, which the toolchain installs into both baked Node versions, bundles tar 7.5.22. Every npm release to date (11.21.3, 12.2.3) bundles the same tar and depends on tar ^7.5.22, while these advisories are fixed only in tar 8.0.0 (CVE-2026-140240: 8.0.2, CVE-2026-140242: 7.5.24); upstream: https://github.com/npm/cli/issues/10404. npm unpacks registry tarballs with it when a session installs a repository's dependencies, which already runs those packages' install scripts in the same sandbox, so a crafted archive gains no more than installing the package does. | npm (toolchain) 11.21.2 | 2027-03-03 |
| CVE-2026-140248 | tar bundled in the toolchain's npm (sandbox) | npm 11.21.2, which the toolchain installs into both baked Node versions, bundles tar 7.5.22. Every npm release to date (11.21.3, 12.2.3) bundles the same tar and depends on tar ^7.5.22, while these advisories are fixed only in tar 8.0.0 (CVE-2026-140240: 8.0.2, CVE-2026-140242: 7.5.24); upstream: https://github.com/npm/cli/issues/10404. npm unpacks registry tarballs with it when a session installs a repository's dependencies, which already runs those packages' install scripts in the same sandbox, so a crafted archive gains no more than installing the package does. | npm (toolchain) 11.21.2 | 2027-03-03 |
| CVE-2026-140249 | tar bundled in the toolchain's npm (sandbox) | npm 11.21.2, which the toolchain installs into both baked Node versions, bundles tar 7.5.22. Every npm release to date (11.21.3, 12.2.3) bundles the same tar and depends on tar ^7.5.22, while these advisories are fixed only in tar 8.0.0 (CVE-2026-140240: 8.0.2, CVE-2026-140242: 7.5.24); upstream: https://github.com/npm/cli/issues/10404. npm unpacks registry tarballs with it when a session installs a repository's dependencies, which already runs those packages' install scripts in the same sandbox, so a crafted archive gains no more than installing the package does. | npm (toolchain) 11.21.2 | 2027-03-03 |
| CVE-2026-140250 | tar bundled in the toolchain's npm (sandbox) | npm 11.21.2, which the toolchain installs into both baked Node versions, bundles tar 7.5.22. Every npm release to date (11.21.3, 12.2.3) bundles the same tar and depends on tar ^7.5.22, while these advisories are fixed only in tar 8.0.0 (CVE-2026-140240: 8.0.2, CVE-2026-140242: 7.5.24); upstream: https://github.com/npm/cli/issues/10404. npm unpacks registry tarballs with it when a session installs a repository's dependencies, which already runs those packages' install scripts in the same sandbox, so a crafted archive gains no more than installing the package does. | npm (toolchain) 11.21.2 | 2027-03-03 |
| CVE-2026-140251 | tar bundled in the toolchain's npm (sandbox) | npm 11.21.2, which the toolchain installs into both baked Node versions, bundles tar 7.5.22. Every npm release to date (11.21.3, 12.2.3) bundles the same tar and depends on tar ^7.5.22, while these advisories are fixed only in tar 8.0.0 (CVE-2026-140240: 8.0.2, CVE-2026-140242: 7.5.24); upstream: https://github.com/npm/cli/issues/10404. npm unpacks registry tarballs with it when a session installs a repository's dependencies, which already runs those packages' install scripts in the same sandbox, so a crafted archive gains no more than installing the package does. | npm (toolchain) 11.21.2 | 2027-03-03 |
| CVE-2026-140252 | tar bundled in the toolchain's npm (sandbox) | npm 11.21.2, which the toolchain installs into both baked Node versions, bundles tar 7.5.22. Every npm release to date (11.21.3, 12.2.3) bundles the same tar and depends on tar ^7.5.22, while these advisories are fixed only in tar 8.0.0 (CVE-2026-140240: 8.0.2, CVE-2026-140242: 7.5.24); upstream: https://github.com/npm/cli/issues/10404. npm unpacks registry tarballs with it when a session installs a repository's dependencies, which already runs those packages' install scripts in the same sandbox, so a crafted archive gains no more than installing the package does. | npm (toolchain) 11.21.2 | 2027-03-03 |
<!-- trivyignore:end -->

**Vendor-blocked advisories.** When the fix for a dependency advisory is blocked because an
upstream vendor still pins the vulnerable version, the advisory may ship as an exception. The
finding stays visible in every scan, Code Health score and Metrics Report; it is never scoped away.
The exception names the blocking package and an expiry, and the first release after the vendor
allows the fix carries it. Example: zod 3.x (GHSA-mrhx-c7xc-m3w5, CVE-2023-54404). The fix needs
zod 4.6.6 or later, and CopilotKit still requires zod ^3.25.
Since 2026-12-10 also orjson 3.13.0 (CVE-2026-111182, CVE-2026-111186, CVE-2026-111189,
CVE-2026-120506, disclosed unpatched): no fixed orjson release exists yet, and langsmith and
langgraph-sdk require orjson; ratifyr's own code never calls it. Expiry 2027-01-10.

## Verifying images

*From 0.1.0 (coming).* Release images are built by the public release workflow from the tagged
commit, signed with keyless cosign, and carry SBOM, OpenVEX and build-provenance attestations (SLSA
Build L2). Verify on ghcr; the same digest verifies on Docker Hub.

```sh
cosign verify ghcr.io/ratifyr/ratifyr-agent:v0.1.0 \
  --certificate-identity-regexp '^https://github.com/ratifyr/ratifyr/.github/workflows/release.yml@refs/tags/v' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com

gh attestation verify oci://ghcr.io/ratifyr/ratifyr-agent:v0.1.0 --owner ratifyr
```

Repeat for `ratifyr-frontend` and the sandbox image.

## Licenses and sources

Every third-party component and its license is listed in
[THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md). Every image carries the license texts under
`/licenses/`. *From 0.1.0 (coming)*, the exact source of every copyleft component ships as a
`ratifyr-sources:<tag>` artifact next to the images (`oras pull ghcr.io/ratifyr/ratifyr-sources:<tag>`);
its `SOURCES.md` maps each component to its source file and sha256, and a release whose sources
cannot all be fetched does not publish. ZAP and the copyleft jars bundled inside it are no longer in
the sandbox: they ship in ratifyr/images' appscan image, whose releases publish the same kind of
artifact (`ghcr.io/ratifyr/appscan-sources`). Sources artifacts are never deleted while any release
image is offered.

## Incident and revocation

If a release turns out to be compromised or dangerously broken:

1. Publish a GitHub Security Advisory that names the affected versions and digests.
2. Tag a new patch release with the fix; its release moves `:latest` to it.
3. List the bad digest in a signed `revoked.json` on the `badges` branch: run the **revoke**
   workflow (`.github/workflows/revoke.yml`, from `main`, in the `revoke` environment) once per bad
   digest. It signs the file keylessly. The upgrade step in [SELF_HOSTING.md](SELF_HOSTING.md) runs
   `scripts/check-revoked.sh`, which verifies the signature (with cosign installed) and refuses a
   listed digest.
4. Never delete a `v*` tag. Keyless cosign signatures cannot be revoked, so the advisory and
   `revoked.json` are how a bad release is marked.
5. If a signing or license key is exposed, rotate it, publish the new public key in the next
   release, and record the old key id as revoked in the advisory.
