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
| CVE-2026-63209 | github.com/klauspost/compress in gitleaks (sandbox) | gitleaks 8.30.1 (2026-03-21) is the newest release; it is built with Go 1.24.11 and these module versions, and no release carries the fixes. It reads only the repository's own files inside the sandbox. | gitleaks 8.30.1 | 2027-02-20 |
| CVE-2025-47913 | golang.org/x/crypto in gitleaks (sandbox) | gitleaks 8.30.1 (2026-03-21) is the newest release; it is built with Go 1.24.11 and these module versions, and no release carries the fixes. It reads only the repository's own files inside the sandbox. | gitleaks 8.30.1 | 2027-02-20 |
| CVE-2026-39828 | golang.org/x/crypto in gitleaks (sandbox) | gitleaks 8.30.1 (2026-03-21) is the newest release; it is built with Go 1.24.11 and these module versions, and no release carries the fixes. It reads only the repository's own files inside the sandbox. | gitleaks 8.30.1 | 2027-02-20 |
| CVE-2026-39829 | golang.org/x/crypto in gitleaks (sandbox) | gitleaks 8.30.1 (2026-03-21) is the newest release; it is built with Go 1.24.11 and these module versions, and no release carries the fixes. It reads only the repository's own files inside the sandbox. | gitleaks 8.30.1 | 2027-02-20 |
| CVE-2026-39830 | golang.org/x/crypto in gitleaks (sandbox) | gitleaks 8.30.1 (2026-03-21) is the newest release; it is built with Go 1.24.11 and these module versions, and no release carries the fixes. It reads only the repository's own files inside the sandbox. | gitleaks 8.30.1 | 2027-02-20 |
| CVE-2026-39831 | golang.org/x/crypto in gitleaks (sandbox) | gitleaks 8.30.1 (2026-03-21) is the newest release; it is built with Go 1.24.11 and these module versions, and no release carries the fixes. It reads only the repository's own files inside the sandbox. | gitleaks 8.30.1 | 2027-02-20 |
| CVE-2026-39832 | golang.org/x/crypto in gitleaks (sandbox) | gitleaks 8.30.1 (2026-03-21) is the newest release; it is built with Go 1.24.11 and these module versions, and no release carries the fixes. It reads only the repository's own files inside the sandbox. | gitleaks 8.30.1 | 2027-02-20 |
| CVE-2026-39835 | golang.org/x/crypto in gitleaks (sandbox) | gitleaks 8.30.1 (2026-03-21) is the newest release; it is built with Go 1.24.11 and these module versions, and no release carries the fixes. It reads only the repository's own files inside the sandbox. | gitleaks 8.30.1 | 2027-02-20 |
| CVE-2026-42508 | golang.org/x/crypto in gitleaks (sandbox) | gitleaks 8.30.1 (2026-03-21) is the newest release; it is built with Go 1.24.11 and these module versions, and no release carries the fixes. It reads only the repository's own files inside the sandbox. | gitleaks 8.30.1 | 2027-02-20 |
| CVE-2026-46597 | golang.org/x/crypto in gitleaks (sandbox) | gitleaks 8.30.1 (2026-03-21) is the newest release; it is built with Go 1.24.11 and these module versions, and no release carries the fixes. It reads only the repository's own files inside the sandbox. | gitleaks 8.30.1 | 2027-02-20 |
| CVE-2026-56854 | golang.org/x/crypto in gitleaks, scc (sandbox) | gitleaks 8.30.1 (2026-03-21) is the newest release; it is built with Go 1.24.11 and these module versions, and no release carries the fixes. It reads only the repository's own files inside the sandbox. scc 4.1.0 (2026-09-07) is the newest release, built with Go 1.27.0; no release carries the fixes. It only counts lines in the repository's own files. | gitleaks 8.30.1, scc 4.1.0 | 2027-02-20 |
| CVE-2026-78661 | golang.org/x/net in scc (sandbox) | scc 4.1.0 (2026-09-07) is the newest release, built with Go 1.27.0; no release carries the fixes. It only counts lines in the repository's own files. | scc 4.1.0 | 2027-02-28 |
| CVE-2026-78669 | golang.org/x/net, stdlib in gitleaks, scc, typescript (sandbox) | gitleaks 8.30.1 (2026-03-21) is the newest release; it is built with Go 1.24.11 and these module versions, and no release carries the fixes. It reads only the repository's own files inside the sandbox. scc 4.1.0 (2026-09-07) is the newest release, built with Go 1.27.0; no release carries the fixes. It only counts lines in the repository's own files. TypeScript 7.0.2, the newest stable release, ships its Go-native compiler built with Go 1.26.4 and golang.org/x/text 0.38.0; no stable release carries the fixes. It compiles the repository's own sources. | gitleaks 8.30.1, scc 4.1.0, typescript 7.0.2 | 2027-02-20 |
| CVE-2026-56851 | golang.org/x/text in gitleaks, scc, typescript (sandbox) | gitleaks 8.30.1 (2026-03-21) is the newest release; it is built with Go 1.24.11 and these module versions, and no release carries the fixes. It reads only the repository's own files inside the sandbox. scc 4.1.0 (2026-09-07) is the newest release, built with Go 1.27.0; no release carries the fixes. It only counts lines in the repository's own files. TypeScript 7.0.2, the newest stable release, ships its Go-native compiler built with Go 1.26.4 and golang.org/x/text 0.38.0; no stable release carries the fixes. It compiles the repository's own sources. | gitleaks 8.30.1, scc 4.1.0, typescript 7.0.2 | 2027-02-20 |
| CVE-2026-56852 | golang.org/x/text in gitleaks, typescript (sandbox) | gitleaks 8.30.1 (2026-03-21) is the newest release; it is built with Go 1.24.11 and these module versions, and no release carries the fixes. It reads only the repository's own files inside the sandbox. TypeScript 7.0.2, the newest stable release, ships its Go-native compiler built with Go 1.26.4 and golang.org/x/text 0.38.0; no stable release carries the fixes. It compiles the repository's own sources. | gitleaks 8.30.1, typescript 7.0.2 | 2027-02-20 |
| CVE-2026-115563 | mcp in semgrep's mcp (sandbox) | semgrep 1.185.0, the newest release outside the 7-day cool-off, pins mcp==1.29.0 (the fix is 1.30.0). The platform runs `semgrep scan` only and never starts semgrep's MCP server. | semgrep (mcp) 1.185.0 | 2027-02-20 |
| CVE-2025-47273 | setuptools in the toolchain's CPython builds (sandbox) | trivy reads setuptools 70.3.0 from pip's vendored package list inside the toolchain's uv-managed CPython builds; pip vendors only pkg_resources from it, not the affected setuptools package_index code. | toolchain CPython (pip's vendored list) 3.15.2/3.14.10 | 2027-02-20 |
| CVE-2025-61726 | stdlib in gitleaks (sandbox) | gitleaks 8.30.1 (2026-03-21) is the newest release; it is built with Go 1.24.11 and these module versions, and no release carries the fixes. It reads only the repository's own files inside the sandbox. | gitleaks 8.30.1 | 2027-02-20 |
| CVE-2025-68121 | stdlib in gitleaks (sandbox) | gitleaks 8.30.1 (2026-03-21) is the newest release; it is built with Go 1.24.11 and these module versions, and no release carries the fixes. It reads only the repository's own files inside the sandbox. | gitleaks 8.30.1 | 2027-02-20 |
| CVE-2026-25679 | stdlib in gitleaks (sandbox) | gitleaks 8.30.1 (2026-03-21) is the newest release; it is built with Go 1.24.11 and these module versions, and no release carries the fixes. It reads only the repository's own files inside the sandbox. | gitleaks 8.30.1 | 2027-02-20 |
| CVE-2026-27145 | stdlib in gitleaks (sandbox) | gitleaks 8.30.1 (2026-03-21) is the newest release; it is built with Go 1.24.11 and these module versions, and no release carries the fixes. It reads only the repository's own files inside the sandbox. | gitleaks 8.30.1 | 2027-02-20 |
| CVE-2026-32280 | stdlib in gitleaks (sandbox) | gitleaks 8.30.1 (2026-03-21) is the newest release; it is built with Go 1.24.11 and these module versions, and no release carries the fixes. It reads only the repository's own files inside the sandbox. | gitleaks 8.30.1 | 2027-02-20 |
| CVE-2026-32281 | stdlib in gitleaks (sandbox) | gitleaks 8.30.1 (2026-03-21) is the newest release; it is built with Go 1.24.11 and these module versions, and no release carries the fixes. It reads only the repository's own files inside the sandbox. | gitleaks 8.30.1 | 2027-02-20 |
| CVE-2026-32283 | stdlib in gitleaks (sandbox) | gitleaks 8.30.1 (2026-03-21) is the newest release; it is built with Go 1.24.11 and these module versions, and no release carries the fixes. It reads only the repository's own files inside the sandbox. | gitleaks 8.30.1 | 2027-02-20 |
| CVE-2026-33811 | stdlib in gitleaks (sandbox) | gitleaks 8.30.1 (2026-03-21) is the newest release; it is built with Go 1.24.11 and these module versions, and no release carries the fixes. It reads only the repository's own files inside the sandbox. | gitleaks 8.30.1 | 2027-02-20 |
| CVE-2026-33814 | stdlib in gitleaks (sandbox) | gitleaks 8.30.1 (2026-03-21) is the newest release; it is built with Go 1.24.11 and these module versions, and no release carries the fixes. It reads only the repository's own files inside the sandbox. | gitleaks 8.30.1 | 2027-02-20 |
| CVE-2026-39820 | stdlib in gitleaks (sandbox) | gitleaks 8.30.1 (2026-03-21) is the newest release; it is built with Go 1.24.11 and these module versions, and no release carries the fixes. It reads only the repository's own files inside the sandbox. | gitleaks 8.30.1 | 2027-02-20 |
| CVE-2026-39836 | stdlib in gitleaks (sandbox) | gitleaks 8.30.1 (2026-03-21) is the newest release; it is built with Go 1.24.11 and these module versions, and no release carries the fixes. It reads only the repository's own files inside the sandbox. | gitleaks 8.30.1 | 2027-02-20 |
| CVE-2026-42499 | stdlib in gitleaks (sandbox) | gitleaks 8.30.1 (2026-03-21) is the newest release; it is built with Go 1.24.11 and these module versions, and no release carries the fixes. It reads only the repository's own files inside the sandbox. | gitleaks 8.30.1 | 2027-02-20 |
| CVE-2026-42504 | stdlib in gitleaks (sandbox) | gitleaks 8.30.1 (2026-03-21) is the newest release; it is built with Go 1.24.11 and these module versions, and no release carries the fixes. It reads only the repository's own files inside the sandbox. | gitleaks 8.30.1 | 2027-02-20 |
| CVE-2026-111943 | stdlib in gitleaks, scc, typescript (sandbox) | gitleaks 8.30.1 (2026-03-21) is the newest release; it is built with Go 1.24.11 and these module versions, and no release carries the fixes. It reads only the repository's own files inside the sandbox. scc 4.1.0 (2026-09-07) is the newest release, built with Go 1.27.0; no release carries the fixes. It only counts lines in the repository's own files. TypeScript 7.0.2, the newest stable release, ships its Go-native compiler built with Go 1.26.4 and golang.org/x/text 0.38.0; no stable release carries the fixes. It compiles the repository's own sources. | gitleaks 8.30.1, scc 4.1.0, typescript 7.0.2 | 2027-02-20 |
| CVE-2026-78667 | stdlib in gitleaks, scc, typescript (sandbox) | gitleaks 8.30.1 (2026-03-21) is the newest release; it is built with Go 1.24.11 and these module versions, and no release carries the fixes. It reads only the repository's own files inside the sandbox. scc 4.1.0 (2026-09-07) is the newest release, built with Go 1.27.0; no release carries the fixes. It only counts lines in the repository's own files. TypeScript 7.0.2, the newest stable release, ships its Go-native compiler built with Go 1.26.4 and golang.org/x/text 0.38.0; no stable release carries the fixes. It compiles the repository's own sources. | gitleaks 8.30.1, scc 4.1.0, typescript 7.0.2 | 2027-02-20 |
| CVE-2026-97031 | stdlib in gitleaks, scc, typescript (sandbox) | gitleaks 8.30.1 (2026-03-21) is the newest release; it is built with Go 1.24.11 and these module versions, and no release carries the fixes. It reads only the repository's own files inside the sandbox. scc 4.1.0 (2026-09-07) is the newest release, built with Go 1.27.0; no release carries the fixes. It only counts lines in the repository's own files. TypeScript 7.0.2, the newest stable release, ships its Go-native compiler built with Go 1.26.4 and golang.org/x/text 0.38.0; no stable release carries the fixes. It compiles the repository's own sources. | gitleaks 8.30.1, scc 4.1.0, typescript 7.0.2 | 2027-02-20 |
| CVE-2026-33818 | stdlib in gitleaks, typescript (sandbox) | gitleaks 8.30.1 (2026-03-21) is the newest release; it is built with Go 1.24.11 and these module versions, and no release carries the fixes. It reads only the repository's own files inside the sandbox. TypeScript 7.0.2, the newest stable release, ships its Go-native compiler built with Go 1.26.4 and golang.org/x/text 0.38.0; no stable release carries the fixes. It compiles the repository's own sources. | gitleaks 8.30.1, typescript 7.0.2 | 2027-02-20 |
| CVE-2026-39822 | stdlib in gitleaks, typescript (sandbox) | gitleaks 8.30.1 (2026-03-21) is the newest release; it is built with Go 1.24.11 and these module versions, and no release carries the fixes. It reads only the repository's own files inside the sandbox. TypeScript 7.0.2, the newest stable release, ships its Go-native compiler built with Go 1.26.4 and golang.org/x/text 0.38.0; no stable release carries the fixes. It compiles the repository's own sources. | gitleaks 8.30.1, typescript 7.0.2 | 2027-02-20 |
| CVE-2026-56853 | stdlib in gitleaks, typescript (sandbox) | gitleaks 8.30.1 (2026-03-21) is the newest release; it is built with Go 1.24.11 and these module versions, and no release carries the fixes. It reads only the repository's own files inside the sandbox. TypeScript 7.0.2, the newest stable release, ships its Go-native compiler built with Go 1.26.4 and golang.org/x/text 0.38.0; no stable release carries the fixes. It compiles the repository's own sources. | gitleaks 8.30.1, typescript 7.0.2 | 2027-02-20 |
| CVE-2026-56858 | stdlib in gitleaks, typescript (sandbox) | gitleaks 8.30.1 (2026-03-21) is the newest release; it is built with Go 1.24.11 and these module versions, and no release carries the fixes. It reads only the repository's own files inside the sandbox. TypeScript 7.0.2, the newest stable release, ships its Go-native compiler built with Go 1.26.4 and golang.org/x/text 0.38.0; no stable release carries the fixes. It compiles the repository's own sources. | gitleaks 8.30.1, typescript 7.0.2 | 2027-02-20 |
| CVE-2026-56859 | stdlib in gitleaks, typescript (sandbox) | gitleaks 8.30.1 (2026-03-21) is the newest release; it is built with Go 1.24.11 and these module versions, and no release carries the fixes. It reads only the repository's own files inside the sandbox. TypeScript 7.0.2, the newest stable release, ships its Go-native compiler built with Go 1.26.4 and golang.org/x/text 0.38.0; no stable release carries the fixes. It compiles the repository's own sources. | gitleaks 8.30.1, typescript 7.0.2 | 2027-02-20 |
| CVE-2026-56860 | stdlib in gitleaks, typescript (sandbox) | gitleaks 8.30.1 (2026-03-21) is the newest release; it is built with Go 1.24.11 and these module versions, and no release carries the fixes. It reads only the repository's own files inside the sandbox. TypeScript 7.0.2, the newest stable release, ships its Go-native compiler built with Go 1.26.4 and golang.org/x/text 0.38.0; no stable release carries the fixes. It compiles the repository's own sources. | gitleaks 8.30.1, typescript 7.0.2 | 2027-02-20 |
| CVE-2026-56862 | stdlib in gitleaks, typescript (sandbox) | gitleaks 8.30.1 (2026-03-21) is the newest release; it is built with Go 1.24.11 and these module versions, and no release carries the fixes. It reads only the repository's own files inside the sandbox. TypeScript 7.0.2, the newest stable release, ships its Go-native compiler built with Go 1.26.4 and golang.org/x/text 0.38.0; no stable release carries the fixes. It compiles the repository's own sources. | gitleaks 8.30.1, typescript 7.0.2 | 2027-02-20 |
| CVE-2026-46600 | stdlib in typescript (sandbox) | TypeScript 7.0.2, the newest stable release, ships its Go-native compiler built with Go 1.26.4 and golang.org/x/text 0.38.0; no stable release carries the fixes. It compiles the repository's own sources. | typescript 7.0.2 | 2027-02-20 |
| CVE-2026-39821 | stdlib, golang.org/x/net in gitleaks, scc, typescript (sandbox) | gitleaks 8.30.1 (2026-03-21) is the newest release; it is built with Go 1.24.11 and these module versions, and no release carries the fixes. It reads only the repository's own files inside the sandbox. TypeScript 7.0.2, the newest stable release, ships its Go-native compiler built with Go 1.26.4 and golang.org/x/text 0.38.0; no stable release carries the fixes. It compiles the repository's own sources. scc 4.1.0 (2026-09-07) is the newest release; it is built with golang.org/x/net 0.56.0, and no release carries the fix. It only counts lines in the repository's own files. | gitleaks 8.30.1, scc 4.1.0, typescript 7.0.2 | 2027-02-20 |
<!-- trivyignore:end -->

**Vendor-blocked advisories.** When the fix for a dependency advisory is blocked because an
upstream vendor still pins the vulnerable version, the advisory may ship as an exception. The
finding stays visible in every scan, Code Health score and Metrics Report; it is never scoped away.
The exception names the blocking package and an expiry, and the first release after the vendor
allows the fix carries it. Example: zod 3.x (GHSA-mrhx-c7xc-m3w5, CVE-2023-54404). The fix needs
zod 4.6.6 or later, and CopilotKit still requires zod ^3.25.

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
cannot all be fetched does not publish. That includes the copyleft jars bundled inside ZAP, the
sandbox's DAST scanner: each one's Maven Central sources jar at the exact version ZAP ships. Sources artifacts are never deleted while any release image
is offered.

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
