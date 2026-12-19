## About this image

The ratifyr sandbox image, published by Bancroftway Systems. This preamble (scripts/image-notices/sandbox.md) is the hand-written part of the image's
`/licenses/THIRD-PARTY-NOTICES.md`; the component table and licence texts below it are generated at
build from the image's own SBOM.

This image is redistributed (SaaS deployments AND on-prem customer installs), so everything baked
into it ships under its own licence. Ground rule: tools are invoked **unmodified as subprocesses**
and shipped as binaries inside a container image — mere aggregation. Copyleft is a compliance
obligation (licence text in the image, notices kept, pinned upstream source named here), not
contamination. What excludes a component: no redistribution grant, or terms forbidding
"as a service" use.

Licence texts live at `/licenses/<tool>/` in the image; pip packages also carry theirs in
`site-packages/*.dist-info/`, npm packages in `node_modules/<pkg>/`. Version pins are the Dockerfile
`ARG`s unless noted.

## Scanners (not in this image)

No scanner, vulnerability database or semgrep rule pack ships in this image. The full check runs in
a separate short-lived container of ratifyr/images' **codescan** image, pulled by the host; the quick
checks while code is written use codescan's own bandit venv and eslint-security lint tree, which the
host copies out of that image into a read-only volume it mounts at `/opt/ratifyr/codescan` at run time.
Those components, their licences, the image's generated notices (every transitive Python and npm
package) and corresponding source for the copyleft ones (semgrep's LGPL-2.1 engine,
eslint-plugin-sonarjs' LGPL-3.0) are distributed with codescan (`ghcr.io/ratifyr/codescan`, its
`/licenses/`, and `ghcr.io/ratifyr/codescan-sources:<tag>`).

## Other tools baked here

| Component | Version pin | SPDX | Upstream source |
|---|---|---|---|
| RTK (Rust Token Killer) | latest release (baked version in `/opt/aidw/tools/agent-clis.json`) | Apache-2.0 | https://github.com/rtk-ai/rtk -- licence at `/licenses/rtk/`; telemetry disabled |
| GitHub Copilot CLI | `copilot.version` in `agent/src/sandbox/tools.lock.json` (tarball and `LICENSE.md` sha256-checked against it) | proprietary (redistribution grant, licence §2) | https://github.com/github/copilot-cli |
| ZAP (Zed Attack Proxy) | `ZAP_VERSION` (2.17.0) with `ZAP_SHA256`; baked version in `/opt/aidw/tools/zap.json` | Apache-2.0 | https://github.com/zaproxy/zaproxy -- licence at `/licenses/zap/LICENSE`; the licences of the libraries ZAP bundles ship in `/opt/aidw/zap/license/`. Installed without the JWT, selenium, webdriverlinux, spiderAjax, client, hud, fuzz and zest add-ons (fuzz and zest bundle jbrofuzz-core, which carries code under the non-open-source JSON License) |
| Eclipse Temurin JRE (ZAP's private runtime) | `ZAP_JRE_VERSION` (21.0.13+9) with a SHA-256 per architecture; baked version in `/opt/aidw/tools/zap.json` | GPL-2.0-only WITH Classpath-exception-2.0 | https://github.com/adoptium/temurin21-binaries (each release also publishes its source tarball, `OpenJDK21U-jdk-sources_*.tar.gz`; source tree https://github.com/adoptium/jdk21u; that exact tarball ships in the release's `ratifyr-sources` artifact) -- licence at `/licenses/zap/LICENSE-temurin-jre`; per-module notices in `/opt/aidw/zap/jre/legal/`. Unmodified, used only to run ZAP |

Copilot CLI's licence §2 permits redistribution only: unmodified, "as part of an application or
service that provides material functionality beyond the Software itself", never standalone, **with
a copy of the licence and all notices included** (that copy is
`/licenses/copilot-cli/LICENSE.md`), and with this application licensed independently.
This image relies on exactly those conditions.

**ZAP's bundled libraries.** ZAP itself and its zap-extensions add-ons are Apache-2.0, but ZAP's
release bundles third-party jars under their own licences, judged one by one from each jar's own
pom (`license-policy.json` `license_overrides`, each with its evidence). Ten are copyleft, shipped
unmodified inside ZAP and run only in ZAP's own Java process, which the platform drives over ZAP's
API: flying-saucer-core and flying-saucer-pdf, jfreechart and swingx-all (LGPL-2.1-or-later), xom
(LGPL-2.1-only), jgrapht-core (LGPL-2.1-or-later OR EPL-1.0), jericho-html (EPL-1.0), javahelp
(GPL-2.0-only WITH Classpath-exception-2.0), and javax.transaction-api and mailapi (CDDL-1.1 OR
GPL-2.0-only WITH Classpath-exception-2.0). Their exact-version source (the Maven Central sources jar)
ships in the release's `ratifyr-sources` artifact.

## Python analyzers

| Component | SPDX | Notes |
|---|---|---|
| ruff / mypy | MIT | installed here (the agent runs them on target repos) |

## npm-installed toolchain

| Component | SPDX | Notes |
|---|---|---|
| pnpm, yarn, typescript, prettier, @angular/cli, @mermaid-js/mermaid-cli, repomix | MIT | |
| lighthouse | Apache-2.0 | |
| oidc-provider | MIT | pipeline-owned fake OIDC identity provider at `/opt/aidw/fakeidp` (e2e test-login only; never in a delivered app) |
| azure-functions-core-tools | MIT | **not in the image**: installed on demand by the host, for Azure Functions repositories only, into a read-only volume the sandbox mounts — Microsoft's release archive at `func.version` in `agent/src/sandbox/tools.lock.json`, sha256-checked |
| Claude Code CLI (`@anthropic-ai/claude-code`, `claude.version` in `agent/src/sandbox/tools.lock.json`) | "© Anthropic PBC. All rights reserved. Use is subject to Anthropic's Commercial Terms of Service." | **no redistribution grant in the package licence**, so **not in the image**: the host installs the locked version on first use from Anthropic's own distribution (npm package sha512, native binary sha256 from Anthropic's per-version manifest) into a read-only volume the sandbox mounts, under the operator's acceptance of Anthropic's terms. The Claude *Agent SDK* is not a way out: its MIT licence covers the SDK wrapper only, and it bundles this same CLI under these same terms |

## Browsers

| Component | SPDX | Notes |
|---|---|---|
| Playwright / playwright-core | Apache-2.0 | |
| chromium-headless-shell (via `playwright install`) | BSD-3-Clause + bundled third-party licences | Chromium's licence and per-component credits: https://chromium.googlesource.com/chromium/src/+/refs/heads/main/LICENSE — one baked browser serves Playwright e2e, mermaid-cli and lighthouse |

## Base image and OS packages

ratifyr/images' `toolchain` (`BASE_IMAGE`, MIT, Ubuntu 26.04): the .NET SDKs (MIT, Microsoft's
tarballs unmodified), Node.js (MIT), CPython (PSF-2.0), uv, mise, gh (MIT) and dotnet-ef (MIT),
each pinned by checksum in that repo's `tools.lock.json`. Their licence texts and the image's
generated `THIRD-PARTY-NOTICES.md` are in `/licenses/`. The Ubuntu packages (git GPL-2.0,
bash/coreutils GPL-3.0, …) carry their licences in `/usr/share/doc/*/copyright`, with source in
Ubuntu's archive at the recorded versions.

## Written into TARGET repos (not shipped in this image)

The convention files ratifyr copies into a repository come from ratifyr/stacks (MIT). Packages
they reference (for example NuGet analyzers in `dotnet/Directory.Build.props`) are restored by the
customer's own build under their own licences; none ships in this image.

## Vendored skill packs

Curated third-party Claude/Copilot skill packs under `plugins/vendor/`, fetched at their latest
upstream commit on every build — curation, licence scoping and per-pack notes live in
`plugins/vendor/vendor-lock.json` (that file is the authority); the exact commits an image was built
from are in `/opt/ai-dev-workflow-plugins/vendor/resolved.txt`. Every pack ships its upstream
LICENSE (and NOTICE where upstream has one) at its plugin root.

| Component | SPDX | Notes |
|---|---|---|
| impeccable engine (`impeccable-linux-<arch>`) | Apache-2.0 | the binary impeccable's skill launcher runs; baked at the skill's own `scripts/VERSION`, checksum-verified — licence + NOTICE at `/licenses/impeccable-engine/` |

## Maintenance

Adding any binary/tool to this image = one row in this preamble (scripts/image-notices/sandbox.md) +
a licence file under `/licenses/`
(the Dockerfile's licence step asserts every dir is non-empty; extend its list when you add a
fetched binary).
