# Per-session dev-tool sandbox (architecture plan Section C).
#
# BASE_IMAGE is ratifyr/images' `toolchain` (Ubuntu 26.04): the two newest GA majors of .NET, Node.js
# and Python baked root-owned and read-only (.NET in /opt/dotnet with dotnet-ef in /opt/dotnet-tools,
# Node as mise system installs with /usr/local/bin/node the newest, CPython as uv-managed installs with
# /usr/local/bin/python3.<minor>; `python3` is Ubuntu's 3.14, which the platform's scripts and the
# Python scanners below use), plus uv, mise, gh, git, build-essential and the libraries a headless
# Chromium needs. This file adds the scanners, the agent CLIs, the hooks and the agent boundary.
# Pinned by digest, never a tag. RELEASE ITEM: the all-zero digest below is a placeholder until
# ratifyr/images publishes toolchain -- a build without --build-arg BASE_IMAGE=<pinned ref or local
# image id> fails at FROM on purpose rather than pull anything unpinned.
ARG BASE_IMAGE=ghcr.io/ratifyr/toolchain@sha256:0000000000000000000000000000000000000000000000000000000000000000

# ── Global version ARGs (declared pre-FROM so both stages can redeclare and inherit them) ──────
# Agent CLIs: pinned in agent/src/sandbox/tools.lock.json (version + per-architecture sha256), not
# here. The Copilot CLI is baked from it in the "latest upstream" section near the end of this file;
# the Claude Code CLI is never baked (no redistribution grant) -- the host installs it on demand
# (tools_installer.py). claude_chat_model.py / copilot_chat_model.py drive these CLIs by per-turn
# exec, so their flags and JSONL fields ARE the compatibility contract: the Copilot flag contract
# runs at build, the Claude one at install.
# The scanners and their baked databases are not installed here: they come from ratifyr/images'
# scanbase (trivy + its DB, syft) and codescan (gitleaks, scc, osv-scanner + its DB, semgrep with the
# MIT rule packs, checkov, bandit, lizard, interrogate, jscpd and the eslint-security toolchain), at
# those images' own paths (/opt/ratifyr/tools/<tool>/, /opt/ratifyr/data/, /opt/ratifyr/codescan/),
# so the versions are whatever those images' tools.lock.json pinned -- one source, never a second set
# of ARGs here. grype (and its 3.4 GB DB), cosign and codescan's own node and CLI are not copied:
# nothing in the sandbox runs them. RELEASE ITEM: both all-zero digests are placeholders until
# ratifyr/images publishes; build with --build-arg SCANBASE_IMAGE=<pinned ref or local image id> and
# CODESCAN_IMAGE=<...> (a build without them fails at FROM rather than pull anything unpinned).
ARG SCANBASE_IMAGE=ghcr.io/ratifyr/scanbase@sha256:0000000000000000000000000000000000000000000000000000000000000000
ARG CODESCAN_IMAGE=ghcr.io/ratifyr/codescan@sha256:0000000000000000000000000000000000000000000000000000000000000000
# mise (multi-language version manager, what lets this immutable image serve a repo needing a
# toolchain it doesn't bake -- Node 22, a Go version) and the GitHub CLI come with BASE_IMAGE, pinned
# in ratifyr/images' tools.lock.json. See the /opt/aidw layout below and bootstrap.sh.

FROM ${SCANBASE_IMAGE} AS scanbase
FROM ${CODESCAN_IMAGE} AS codescan
# Build-time inputs from the repository root for the image's generated notices (the `notices` stage):
# scripts/notices.py and its helpers, the preamble, license-policy.json, LICENSE, .github/syft-image.yaml.
# Every build passes --build-context repo=<repository root>; without it this stage is empty and the build
# fails at the notices stage's first COPY, so no image ships without its notices.
FROM scratch AS repo

# ── final stage ────────────────────────────────────────────────────────────────────────────────
# Named so the image.env stage at the very end can build on it (see there).
FROM ${BASE_IMAGE} AS sandbox

# Piped RUN commands below (curl | sha256sum, curl | python3) need pipefail or a failing curl can
# silently pass.
SHELL ["/bin/bash", "-o", "pipefail", "-c"]
# toolchain runs as 10001 with HOME=/tmp; this file builds as root with root's home, and the image
# ends as vscode with vscode's (set again beside `USER vscode` below). An image-level HOME applies to
# every docker exec user, and the entrypoint keeps the git credential under $HOME -- never /tmp.
USER root
ENV HOME=/root
# Vendor telemetry and update checks off (telemetry-optouts.env; scripts/check-telemetry-env.mjs)
ENV NEXT_TELEMETRY_DISABLED=1 \
    COPILOTKIT_TELEMETRY_DISABLED=true \
    npm_config_update_notifier=false \
    npm_config_fund=false \
    YARN_ENABLE_TELEMETRY=0 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    DOCKER_CLI_HINTS=false \
    DOTNET_CLI_TELEMETRY_OPTOUT=1 \
    DOTNET_NOLOGO=1 \
    DOTNET_CLI_WORKLOAD_UPDATE_NOTIFY_DISABLE=true \
    DOTNET_SKIP_FIRST_TIME_EXPERIENCE=1 \
    POWERSHELL_TELEMETRY_OPTOUT=1 \
    POWERSHELL_UPDATECHECK=Off \
    NG_CLI_ANALYTICS=false \
    FUNCTIONS_CORE_TOOLS_TELEMETRY_OPTOUT=1 \
    AZURE_CORE_COLLECT_TELEMETRY=false \
    AZURE_CORE_SURVEY_MESSAGE=false \
    GH_NO_UPDATE_NOTIFIER=1 \
    MISE_DISABLE_UPDATE_WARNING=1 \
    CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1 \
    DISABLE_TELEMETRY=1 \
    DISABLE_ERROR_REPORTING=1 \
    DISABLE_AUTOUPDATER=1 \
    DISABLE_BUG_COMMAND=1 \
    RTK_TELEMETRY_DISABLED=1 \
    SEMGREP_SEND_METRICS=off \
    SEMGREP_ENABLE_VERSION_CHECK=0 \
    DOTNET_SDK_VULNERABILITY_CHECK_DISABLE=true \
    TRIVY_SKIP_VERSION_CHECK=true \
    GRYPE_CHECK_FOR_APP_UPDATE=false \
    SYFT_CHECK_FOR_APP_UPDATE=false \
    NUXT_TELEMETRY_DISABLED=1 \
    ASTRO_TELEMETRY_DISABLED=1 \
    TURBO_TELEMETRY_DISABLED=1 \
    STORYBOOK_DISABLE_TELEMETRY=1 \
    GATSBY_TELEMETRY_DISABLED=1 \
    CHECKPOINT_DISABLE=1 \
    EXPO_NO_TELEMETRY=1 \
    VERCEL_TELEMETRY_DISABLED=1 \
    WRANGLER_SEND_METRICS=false \
    NETLIFY_TELEMETRY_DISABLED=1 \
    DENO_NO_UPDATE_CHECK=1 \
    DO_NOT_TRACK=1 \
    SAM_CLI_TELEMETRY=0 \
    CLOUDSDK_CORE_DISABLE_USAGE_REPORTING=true \
    PULUMI_SKIP_UPDATE_CHECK=true \
    STRIPE_CLI_TELEMETRY_OPTOUT=1 \
    K6_NO_USAGE_REPORT=true

# The @playwright/mcp server was REMOVED, not left dormant: nothing attached it once ac-to-tests
# stopped (graph.py's "Deleted rather than left dormant" note explains why -- that stage runs before
# any app exists, and selectors are authored via data-testid rather than discovered). Keeping an
# unused MCP server also FORCED this version pin: PLAYWRIGHT_VERSION had to equal @playwright/mcp's
# own `playwright` dependency, and the MCP team pins alphas deliberately, which is why this image
# once ran a 1.63.0-alpha. It now runs a STABLE release, deliberately: a prerelease never satisfies a
# semver peer range, so every `npm install` in a Next app (peer `@playwright/test ^1.51.1`) failed
# with ERESOLVE, and `--legacy-peer-deps` then skipped the new package's own peers (Phase 2
# acceptance, 2026-10-14). This ARG is the only copy of the version: the bootstrap report records it
# as manifest.json's toolchain.playwright_version, which the prompts and the ac-to-tests skill read.
# renovate: datasource=npm depName=playwright
ARG PLAYWRIGHT_VERSION=1.64.1
# Lighthouse: e2e_nodes.py runs it against the booted app (performance + accessibility categories
# only) inside e2e's live-app window -- deliberately NOT part of repo_scan (whose contract is
# offline, no running app). Pinned like every gate tool: a score is only comparable across runs if
# the auditor didn't move underneath it. It drives the SAME baked headless shell as everything
# else via CHROME_PATH (no second browser download) -- compatibility verified against a rebuilt
# image before any run trusts the numbers; if the headless shell proves insufficient, bake full
# chromium here instead of ever fetching at session time.
# renovate: datasource=npm depName=lighthouse
ARG LIGHTHOUSE_VERSION=13.4.1
# Everything below was unpinned ("neither gate reads a specific tool version, just parses
# whatever JSON/CSV shape the latest release emits") until 2026-09-01, when the deploy pipeline's
# security gate was tightened to block on hadolint's DL3008/13/16 (pin every apt/pip/npm install)
# with no exceptions -- pinned like every other tool in this file now, same reproducibility
# reasoning, even for the ones whose own output format is version-agnostic.
# renovate: datasource=npm depName=@mermaid-js/mermaid-cli
ARG MERMAID_CLI_VERSION=11.16.0
# Compressed codebase map for draft turns (agent/src/codebase_map.py). Needs Node >= 22 (the image's
# nodejs above satisfies it); --compress's tree-sitter grammars ship as wasm in the package, so it
# runs offline. The install RUN below calls `repomix --version` so a broken install fails the build:
# the TOOLS manifest swallows probe failures and the map fails soft at runtime, so it would
# otherwise go unnoticed.
# renovate: datasource=npm depName=repomix
ARG REPOMIX_VERSION=1.18.1
# renovate: datasource=npm depName=pnpm
ARG PNPM_VERSION=11.28.12
# renovate: datasource=npm depName=yarn
ARG YARN_VERSION=1.22.22
# renovate: datasource=npm depName=typescript
ARG TYPESCRIPT_VERSION=7.0.2
# renovate: datasource=npm depName=eslint
ARG ESLINT_GLOBAL_VERSION=10.9.1
# renovate: datasource=npm depName=prettier
ARG PRETTIER_VERSION=3.9.6
# renovate: datasource=npm depName=@angular/cli
ARG ANGULAR_CLI_VERSION=22.2.7
# renovate: datasource=pypi depName=ruff
ARG RUFF_VERSION=0.16.5
# renovate: datasource=pypi depName=mypy
ARG MYPY_VERSION=2.3.1
# Used by sandbox-image/hooks/coverage_parsing.py's same-turn coverage-replay Stop hook, which
# parses a Cobertura XML artifact the sandbox's OWN test run just wrote -- defusedxml over stdlib
# xml.etree specifically because agent/src/gates/test_coverage_gate.py (the host-side original this
# hook is a byte-identical copy of, per AGENTS.md's drift-guard convention) already made that
# choice, and duplicating the SAME parser in two libraries would be exactly the kind of drift this
# extraction pattern exists to prevent.
# renovate: datasource=pypi depName=defusedxml
ARG DEFUSEDXML_VERSION=0.7.1

USER root

# ── /opt/aidw: where anything installed at *runtime* goes ──────────────────────────────────────
# The image is immutable; a container is not. A repo that needs a toolchain this image doesn't
# ship installs it here, never into /workspace/repo (which is the user's actual source tree) and
# never via apt (the container runs as non-root `vscode`, so that isn't possible by construction
# -- a genuine OS-package need is a BASE_IMAGE change instead).
#
#   /opt/aidw/tools -- executables: mise-installed SDKs, npm's global prefix, go install bins.
#                      Lives in the container's writable layer and dies with the session, on
#                      purpose: an executable on PATH is the artifact that would carry an attack
#                      between two sessions running different customers' untrusted repos.
#   /opt/aidw/cache -- package caches: npm, NuGet, pip, uv, mise downloads. Content-addressed
#                      data, safe to share, and mounted as a per-owner named volume by
#                      agent/src/sandbox/local_docker.py. Playwright browsers are NOT here --
#                      see /opt/playwright-browsers below (baked at build time, never a runtime
#                      install, so there is nothing version-drifted or partially-extracted for
#                      concurrent sessions of the same owner to race on).
#
# Both are created AND declared here rather than only at mount time, so the container behaves
# identically with or without a volume attached -- the mount is purely an accelerator, never a
# correctness dependency.
ENV AIDW_TOOLS_DIR=/opt/aidw/tools \
    AIDW_CACHE_DIR=/opt/aidw/cache \
    MISE_DATA_DIR=/opt/aidw/tools/mise \
    MISE_CACHE_DIR=/opt/aidw/cache/mise \
    npm_config_cache=/opt/aidw/cache/npm \
    NUGET_PACKAGES=/opt/aidw/cache/nuget \
    PIP_CACHE_DIR=/opt/aidw/cache/pip \
    UV_CACHE_DIR=/opt/aidw/cache/uv \
    UV_PYTHON_INSTALL_DIR=/opt/aidw/tools/python \
    UV_PYTHON_BIN_DIR=/opt/aidw/tools/python/bin \
    MISE_IDIOMATIC_VERSION_FILE_ENABLE_TOOLS=node \
    npm_config_prefix=/usr \
    PLAYWRIGHT_BROWSERS_PATH=/opt/playwright-browsers \
    DOTNET_CLI_TELEMETRY_OPTOUT=1
# Toolchains a repo declares that the image does not bake (bootstrap.sh) land in session-writable
# dirs under /opt/aidw/tools, never under the per-owner /opt/aidw/cache volume, which must hold no
# executable (asserted at the end of this file):
#   - Node: mise. MISE_DATA_DIR holds on-demand versions; the baked majors are mise *system* installs
#     (BASE_IMAGE's MISE_SYSTEM_DATA_DIR, shims on PATH), which mise resolves without a copy.
#     MISE_IDIOMATIC_VERSION_FILE_ENABLE_TOOLS=node: mise reads .nvmrc / .node-version only when
#     told to since 2025.10 -- without it a repo's .nvmrc silently ran the newest Node.
#   - Python: uv. UV_PYTHON_INSTALL_DIR holds on-demand CPythons (python3.<minor> links in
#     UV_PYTHON_BIN_DIR); the baked ones stay /usr/local/bin/python3.<minor>, which uv finds on PATH.
#     Not mise: it would download a second copy of a Python the image already bakes.
#   - .NET: an SDK global.json pins that is not baked, from dotnet-install.sh into tools/dotnet,
#     first on PATH so its muxer (which knows only that SDK) answers for the repo.
# npm's global prefix is /usr (as with NodeSource's Node before): global packages land in
# /usr/lib/node_modules, root-owned, never inside a baked Node -- whose dir a repo pinned to the
# other major would not see -- and e2e_nodes / the selftests keep their NODE_PATH.
# mise's shims live under MISE_DATA_DIR, not under a bare tools/shims -- getting this wrong means
# every mise-installed toolchain is invisible at runtime.
ENV PATH=/opt/aidw/tools/bin:/opt/aidw/tools/mise/shims:/opt/aidw/tools/python/bin:/opt/aidw/tools/dotnet:/opt/dotnet-tools:$PATH

# dotnet-ef ships in BASE_IMAGE at /opt/dotnet-tools (--tool-path, root-owned, major = the newest
# baked SDK). Observed live (run 8be5b4eb, PS-4): with no dotnet-ef, the model swapped the plan's
# "generate and apply the initial EF Core migration" for Database.EnsureCreatedAsync() -- delivered
# repos then carry no migrations at all. Per-project Microsoft.EntityFrameworkCore.Design stays a
# repo-level PackageReference the model adds (runtime NuGet, cached).

RUN set -eux; \
    mkdir -p /opt/aidw/tools/bin /opt/aidw/cache; \
    chmod -R a+rwX /opt/aidw

# Node/npm, Python, uv, gh, git, curl and both .NET SDKs come with BASE_IMAGE; this proves them.
# /usr/bin/dotnet (as on the .NET SDK image before): the platform's and verify mode's root-owned
# PATHs (provider.PLATFORM_PATH, bin/run-as-agent) and repo_scan's _BIN do not hold /opt/dotnet.
# The Copilot CLI is installed in the "latest upstream" section near the end of this file, not
# here: a refresh there must not rebuild every expensive layer below this one.
# npm's download cache (npm_config_cache, /opt/aidw/cache/npm) is a BuildKit cache mount on every RUN
# that runs npm, so it never lands in a layer. It used to: 965 MB baked as a "seed" for the per-owner
# cache volume, plus a 1.01 GB copy when the ownership pass below re-chowned it to agent. Measured
# 2026-11-21 on a typical Next.js install (321 packages): 109 s and 172 s with the seed, 126 s and 219 s
# without -- 17 to 47 s saved, once per repository owner per host, against ~0.95 GB more on every pull
# of every image version (and a seed that goes stale as package versions move).
RUN set -eux; \
    ln -s /opt/dotnet/dotnet /usr/bin/dotnet; \
    dotnet --list-sdks; dotnet-ef --version; \
    node --version; npm --version; test "$(npm root -g)" = /usr/lib/node_modules; \
    python3 --version; python --version; uv --version; gh --version; mise --version; git --version

# agent/src/sandbox/baked-runtimes.json is what the agent believes this image bakes (templates_check
# judges a stack's `runtimes` against it). Prove it against the image's real SDKs: .NET SDK majors,
# mise's system Node installs, the baked CPythons. Any difference fails the build, by name.
RUN --mount=type=bind,from=src,source=sandbox/baked-runtimes.json,target=/tmp/baked-runtimes.json \
    python3 - <<'PY'
import glob, json, os, re, subprocess
want = {k: set(v) for k, v in json.load(open("/tmp/baked-runtimes.json"))["runtimes"].items()}
sdks = subprocess.run(["dotnet", "--list-sdks"], capture_output=True, text=True, check=True).stdout
node_dir = os.environ.get("MISE_SYSTEM_DATA_DIR", "/usr/local/share/mise") + "/installs/node"
have = {
    "dotnet": {line.split(".")[0] for line in sdks.splitlines() if line.strip()},
    "node": {v.split(".")[0] for v in os.listdir(node_dir) if re.fullmatch(r"\d+\.\d+\.\d+", v)},
    "python": {".".join(m.group(1).split(".")[:2]) for p in glob.glob("/opt/ratifyr/python/cpython-*")
               if (m := re.match(r"cpython-(\d+\.\d+\.\d+)-", os.path.basename(p)))},
}
bad = {k: {"baked-runtimes.json": sorted(want.get(k, ())), "image": sorted(have.get(k, ()))}
       for k in sorted(want.keys() | have.keys()) if want.get(k, set()) != have.get(k, set())}
if bad:
    raise SystemExit(f"agent/src/sandbox/baked-runtimes.json disagrees with this image: {bad}")
print("baked runtimes match the image:", {k: sorted(v) for k, v in have.items()})
PY

# Playwright MCP + its exact-matching browser build, baked at BUILD time into
# /opt/playwright-browsers (root-owned, world-readable) -- this is now the ONE browser path for
# everything that runs Playwright in this image: target repos' own e2e test runs (e2e_nodes.py,
# via the global
# PLAYWRIGHT_BROWSERS_PATH env set above). No runtime `playwright install` happens anywhere in
# this image -- deterministic version, no runtime npm/browser fetch in a container running
# untrusted repos, and no concurrent-extraction race between sessions of the same owner (the
# problem a writable, per-owner cache volume had).
# chromium-headless-shell, not full chromium: --headless only is what both the MCP and e2e_nodes'
# `playwright test` runs need, and the headless shell is roughly half the size.
# The stable /usr/local/bin/aidw-headless-shell symlink exists for mermaid-cli's Puppeteer (next
# layer), which reuses THIS browser read-only via PUPPETEER_EXECUTABLE_PATH instead of downloading
# a second full Chromium (~450 MB saved).
# `@playwright/test` is installed globally ALONGSIDE `playwright`, at the same pinned version. It is
# the package a generated repo's specs and config actually import, and it was previously absent:
# /usr/lib/node_modules/@playwright held only `mcp`, so an idiomatic
# `import { test } from '@playwright/test'` died with MODULE_NOT_FOUND and e2e_nodes had to write a
# compatibility shim into the target repo at run time. Installing it here makes that shim a fallback
# rather than the mechanism, and keeps repo and image on one Playwright version -- which is also what
# keeps the baked browser revision correct.
RUN --mount=type=cache,id=aidw-npm-build,target=/opt/aidw/cache/npm,sharing=locked set -eux; \
    npm install -g "playwright@${PLAYWRIGHT_VERSION}" \
        "@playwright/test@${PLAYWRIGHT_VERSION}" \
        "lighthouse@${LIGHTHOUSE_VERSION}"; \
    playwright install chromium-headless-shell; \
    chmod -R a+rX /opt/playwright-browsers; \
    ln -s "$(ls /opt/playwright-browsers/chromium_headless_shell-*/chrome-headless-shell-linux64/chrome-headless-shell)" \
        /usr/local/bin/aidw-headless-shell
ENV PUPPETEER_EXECUTABLE_PATH=/usr/local/bin/aidw-headless-shell
# Lighthouse's chrome-launcher honors CHROME_PATH the same way Puppeteer honors the line above --
# one baked browser serves Playwright e2e, mermaid-cli, and lighthouse.
ENV CHROME_PATH=/usr/local/bin/aidw-headless-shell
# Build-time guard: agent/sandbox-image/playwright/aidw.lighthouse.mjs launches Chrome through
# lighthouse's OWN bundled chrome-launcher (`require('lighthouse/node_modules/chrome-launcher')`,
# resolved via NODE_PATH, exactly as e2e_nodes.py's _lighthouse_command invokes it), not through a
# top-level `chrome-launcher` dependency -- a lighthouse version bump that stops vendoring it there
# would silently break every signed-in Lighthouse audit at RUN time instead of at build time. Fail
# the image build instead: same specifier, same resolution base (NODE_PATH).
RUN NODE_PATH=/usr/lib/node_modules node -e "require.resolve('lighthouse/node_modules/chrome-launcher')"

# P3's diagram-validation gate (agent/src/gates/diagram_gate.py) renders Mermaid source via
# @mermaid-js/mermaid-cli, which needs a headless Chromium (Puppeteer): it reuses the Playwright
# headless shell baked above (PUPPETEER_EXECUTABLE_PATH env + "headless": "shell" in
# mermaid-puppeteer-config.json) and the shared libraries BASE_IMAGE installs for it. Do NOT
# apt-install Ubuntu's `chromium`: it is a snap-only stub with no browser inside a container. Both
# skip-download spellings are set: PUPPETEER_SKIP_DOWNLOAD is current, PUPPETEER_SKIP_CHROMIUM_DOWNLOAD
# covers older bundled puppeteers.
RUN --mount=type=cache,id=aidw-npm-build,target=/opt/aidw/cache/npm,sharing=locked set -eux; \
    PUPPETEER_SKIP_DOWNLOAD=1 PUPPETEER_SKIP_CHROMIUM_DOWNLOAD=1 \
        npm install -g "@mermaid-js/mermaid-cli@${MERMAID_CLI_VERSION}"

# P8's quality scanners (jscpd, lizard, semgrep, checkov, interrogate, bandit) come from codescan --
# the scanner block above. repomix is the sandbox's own (the codebase map), so it stays here.
# Azure Functions Core Tools (`func`, ~0.8 GB) is NOT baked: the host installs the version pinned in
# agent/src/sandbox/tools.lock.json into a root-owned volume mounted read-only at
# /opt/aidw/tools-ro/func, for sessions whose repo is an Azure Functions project (tools_installer.py;
# images segment section 4.3 row 5). See the on-demand tools block in the latest upstream section.
RUN --mount=type=cache,id=aidw-npm-build,target=/opt/aidw/cache/npm,sharing=locked set -eux; \
    npm install -g "repomix@${REPOMIX_VERSION}"; \
    repomix --version

# Front-end and Python quality toolchain. These are the deterministic signal for non-.NET repos:
# preflight_nodes.apply_stack_conventions writes eslint.config.mjs / ruff.toml / mypy.ini into a
# target repo, and the rebuild verifier session runs the repo's own build/lint/typecheck commands
# (`tsc --noEmit --strict`, `ruff check`, `mypy`, the repo's eslint where it has one) so a
# violation fails the build the same way an analyzer warning does under `dotnet build
# -warnaserror`. JS/TS SECURITY linting no longer rides that path at all: repo_scan.py's
# `eslint-security` adapter runs codescan's /opt/ratifyr/codescan/lint config (security + sonarjs rules only,
# --no-config-lookup) on every repo with a package.json, own-config or not.
#
# Deliberately NOT installed globally: React and Vue. Neither has a global CLI worth having (they
# are scaffolded per-project via `npm create`), and a repo's own React/Vue lint plugins are
# installed into that repo as devDependencies by the conventions hook -- a global copy would only
# drift from the version the repo actually resolves. Angular is the exception: `ng` genuinely is a
# global CLI.
#
# eslint/typescript/prettier are here for repos that have no package.json of their own to install
# into; a repo that does has its own pinned copies, and `npx` prefers those. npm_config_prefix is
# /usr (ENV above) so these land in /usr/lib/node_modules and /usr/bin (root-owned, immutable at
# runtime) rather than in the runtime-writable /opt/aidw/tools -- nothing in the pipeline installs global
# npm packages at runtime, and keeping the two separate means an untrusted repo cannot shadow a
# tool a gate depends on.
RUN --mount=type=cache,id=aidw-npm-build,target=/opt/aidw/cache/npm,sharing=locked set -eux; \
    npm install -g "pnpm@${PNPM_VERSION}" "yarn@${YARN_VERSION}" "typescript@${TYPESCRIPT_VERSION}" \
        "eslint@${ESLINT_GLOBAL_VERSION}" "prettier@${PRETTIER_VERSION}" "@angular/cli@${ANGULAR_CLI_VERSION}"; \
    uv pip install --system --break-system-packages --python /usr/bin/python3 --no-cache \
        "ruff==${RUFF_VERSION}" "mypy==${MYPY_VERSION}" "defusedxml==${DEFUSEDXML_VERSION}"

# ── /opt/aidw/test: pipeline-owned vitest + coverage provider, same isolation rationale ────────
# vitest resolves @vitest/coverage-v8 from its own node_modules (they're siblings here), so the
# coverage gate never installs a provider into the target repo. A c8 wrapper does NOT work as an
# alternative: vitest's pool workers never inherit the wrapper's V8 coverage collection
# (observed live: a real suite measured a hard 0.0%).
COPY test/ /opt/aidw/test/
# hadolint ignore=DL3003
RUN --mount=type=cache,id=aidw-npm-build,target=/opt/aidw/cache/npm,sharing=locked set -eux; \
    cd /opt/aidw/test; \
    npm install --no-audit --no-fund; \
    test -x node_modules/.bin/vitest

# ── /opt/aidw/fakeidp: pipeline-owned fake OIDC identity provider, same isolation rationale ─────
# A local oidc-provider stood up during e2e for OIDC apps (Entra/Google/generic) so sign-in can be
# tested with declared test users -- no real tenant, secret, or consent. Resolves oidc-provider from
# its own node_modules; agent/src/fake_idp.py boots it as `node /opt/aidw/fakeidp/server.js`.
COPY fakeidp/ /opt/aidw/fakeidp/
# hadolint ignore=DL3003
RUN --mount=type=cache,id=aidw-npm-build,target=/opt/aidw/cache/npm,sharing=locked set -eux; \
    cd /opt/aidw/fakeidp; \
    npm install --no-audit --no-fund; \
    test -d node_modules/oidc-provider; \
    node -e "require('/opt/aidw/fakeidp/package.json')"

# mise usage note: driven at container start by bootstrap.sh from files the repo itself declares
# (.tool-versions, mise.toml, .nvmrc, .node-version) -- never from an LLM's guess -- and restricted
# there to mise's own tool registry, because an arbitrary asdf plugin URL in a repo-supplied
# mise.toml is third-party shell that would otherwise run automatically before anything else in the
# container starts.

# ── Offline scan data: the vulnerability databases and semgrep rules, baked at BUILD time ──────
# Nothing in src/repo_scan.py touches the network at scan time -- with ONE deliberate exception:
# the `outdated` staleness probe (metrics_compute only), which is fail-open and excluded from
# content_hash for exactly the reproducibility reason below. Two reasons, both load-bearing:
#
#   1. Reproducibility. A scan is only comparable against a baseline taken days earlier if the
#      database did not move underneath it -- otherwise the delta reports advisory-feed churn as
#      if it were a code change. Both reports record their db_version and the delta flags drift.
#   2. The container runs untrusted repos. Fewer outbound fetches at scan time is strictly better.
#
# The databases (trivy's from scanbase, OSV's npm/NuGet/PyPI from codescan, java-db never) and the
# MIT semgrep rule packs (codescan's, SHA-pinned and licence-asserted in ratifyr/images'
# tools.lock.json) arrive with the scanner block above; those images' builds fail on an empty
# database or a non-permissive rule. A session reads the refreshed copy on the scan-data volume when
# it has one (sandbox/scan_data.py), the baked OSV one otherwise. trivy's has no baked tree: it ships
# as an archive scan_data.py unpacks into that volume (see the scanner block), so its cache dir is
# always the volume's.
ENV AIDW_OSV_DB_DIR=/opt/ratifyr/data/osv \
    AIDW_SEMGREP_RULES_DIR=/opt/ratifyr/codescan/semgrep-rules \
    TRIVY_CACHE_DIR=/opt/aidw/scandata/current/trivy-cache

# ponytail: nuget-license (P11d's .NET license scan) intentionally NOT installed here -- it's a
# `dotnet tool` pulled from NuGet at scan time in a *target* repo's own container, not something
# this base image can usefully pre-install (no target repo/lockfile exists yet at image-build
# time). p11_gates.py's command already tolerates it being absent (best-effort, non-fatal).

# dotnet/sdk's base image has no non-root user; devcontainer images conventionally run as
# "vscode" and this repo's entrypoint.sh/provisioning code doesn't need to care which base
# provided the user, so create one here for parity either way.
#
# Auth Phase 3a (rulings R1/R4): `vscode` is the PLATFORM user -- git, the fake IdP, the secrets,
# the checks. Every piece of repo content (installs, builds, tests, the app, the agent CLIs) runs
# as the separate `agent` user through /opt/aidw/bin/run-as-agent, so agent-written code can't
# read the platform's secrets, plant a binary the platform runs, rewrite the git dir or kill a
# platform process. Group `aidw` holds both, and is what makes the work tree shared.
#   - all three ids are PINNED (build args). The provider's provision self-test checks agent's uid,
#     and workspace and cache volumes keep the uid that wrote them, so none may drift between builds
#     or base images: vscode is 1655, the id useradd picked on the .NET SDK base (ubuntu 1000, app
#     1654) that every existing workspace volume is owned by -- on BASE_IMAGE the next free id is
#     10002 (toolchain's own user is 10001, nologin, owning nothing).
#   - both homes are 0700: /home/vscode holds the secrets (aidw/, 0700) and platform scratch
#     (tmp/, 0700); /home/agent holds the CLI homes, caches and the nudge markers (below).
#   - Ubuntu's `ubuntu` user (uid 1000, group `sudo`, which /etc/sudoers grants everything) is
#     deleted here; the sudo layer below also empties the group and fails the build if anyone is left
#     in it, so the launcher stays the only grant there is.
ARG AIDW_PLATFORM_UID=1655
ARG AIDW_AGENT_UID=2001
ARG AIDW_GROUP_GID=2000
RUN set -eux; \
    userdel -r ubuntu 2>/dev/null || userdel ubuntu; \
    ! getent passwd ubuntu; \
    groupadd -g "$AIDW_PLATFORM_UID" vscode; \
    useradd -m -u "$AIDW_PLATFORM_UID" -g vscode -s /bin/bash vscode; \
    groupadd -g "$AIDW_GROUP_GID" aidw; \
    usermod -aG aidw vscode; \
    useradd -l -u "$AIDW_AGENT_UID" -g aidw -m -d /home/agent -s /bin/bash agent; \
    chmod 0700 /home/vscode /home/agent; \
    install -d -o vscode -g vscode -m 0700 /home/vscode/aidw /home/vscode/tmp

COPY entrypoint.sh /usr/local/bin/ai-dev-workflow-entrypoint.sh
COPY bootstrap.sh /usr/local/bin/ai-dev-workflow-bootstrap.sh
# Agent Plugin content (skills/commands/MCP servers for GitHub Copilot CLI) -- see
# agent/sandbox-image/README.md and agent/src/config.py's COPILOT_PLUGIN_DIRECTORIES for
# the matching in-container path this must stay in sync with.
#
# ai-dev-workflow/ is this project's own first-party skill pack -- committed to git, copied
# directly like everything else in this stage.
COPY plugins/ai-dev-workflow/ /opt/ai-dev-workflow-plugins/ai-dev-workflow/
COPY plugins/.claude-plugin/ /opt/ai-dev-workflow-plugins/.claude-plugin/
# vendor/ (third-party skill packs) is fetched in the "latest upstream" section near the end.
# The puppeteer config the mermaid-cli comment far above (and diagram_gate._render_one's own `-p`
# flag) has always named, but which nothing ever created: mmdc aborted with `Configuration file
# "/opt/ai-dev-workflow-plugins/mermaid-puppeteer-config.json" doesn't exist` on EVERY diagram, so
# verify_plan_diagrams failed the plan stage on every lap and spent its whole max_verify_cycles
# budget redrafting a plan whose Mermaid was fine (observed live, blazor-dotnet s01: two wasted
# laps; the identical source rendered the moment this file existed). Written here, last, rather
# than beside the mermaid install: this is a leaf artifact nothing above depends on, so a change to
# it rebuilds one cheap layer instead of every expensive install below it. "headless": "shell"
# matches the Playwright headless shell PUPPETEER_EXECUTABLE_PATH points at; --no-sandbox is
# required to run it as a non-root container user without --cap-add=SYS_ADMIN. The chown below
# covers this file too.
RUN printf '%s\n' \
      '{' \
      '  "headless": "shell",' \
      '  "args": ["--no-sandbox", "--disable-setuid-sandbox", "--disable-dev-shm-usage"]' \
      '}' \
      > /opt/ai-dev-workflow-plugins/mermaid-puppeteer-config.json

# Deterministic Stop hooks (file-based-editing plan follow-up, 2026-09-17): same-turn nudges that
# catch a problem before a whole draft/audit/verify lap is wasted discovering it after the fact.
# See each script's own header for its full mechanism and the live incident that motivated it:
#   - require-skills-stop.mjs: REQUIRED_SKILLS_BY_STAGE (agent/src/config.py) actually invoked,
#     not just claimed -- specification's draft skipped two MANDATORY-worded required skills twice
#     in a row before this existed.
#   - check-citation-drop-stop.mjs: catches a mass existing_us_id/existing_ac_id citation-drop (a
#     redraft reconstructing the file from memory instead of editing it) before the whole lap is
#     spent on the auditor fixing it -- observed live, all 25 stories/~113 criteria at once.
#   - check-plan-schema-stop.mjs (2026-09-19): validates _draft/steps.json and manifest.json
#     against agent/src/schemas.py's exported JSON Schemas (lib/json-schema-lite.mjs, a generic,
#     dependency-free walker -- no hook hand-encodes a model's field names), plus wireframe/diagram
#     file-existence, the wireframe count cap, and wireframe self-containment (ported from
#     gates/diagram_gate.py) -- all four caught the SAME income-investor plan run's redrafts on
#     2026-09-19: a manifest field typed `type` instead of `kind`, a referenced wireframe with no
#     .html file, 7 wireframes over the cap of 6, and one containing a forbidden <iframe>.
#   - check-narrative-format-stop.mjs (2026-09-19): the User Story narrative template check -- by
#     shelling out to gates/narrative_format_checks.py (COPY'd in below UNMODIFIED, stdlib-only,
#     extracted 2026-09-29 from spec_ledger.py's `check_narrative_format`), the real implementation
#     spec_ledger.py itself imports, not a second hand-ported JS copy. Observed costing a redraft
#     lap in BOTH of that day's re-verification runs (sessions 6244ef47 and 5905ba13).
#   - check-full-read-stop.mjs (2026-09-19): same-turn counterpart of the Review-depth safety net
#     (graph.py's _verify_specification_ledger / gates/diagram_gate.py's _load_and_sync_plan_steps)
#     -- proves the AUDIT session's own transcript covers the whole target file with Read calls
#     before the turn ends. Activated via AIDW_AUDIT_FULL_READ_FILE (claude_chat_model.py's/
#     copilot_chat_model.py's `_full_read_env_prefix`), audit role only. CLAUDE-ONLY BY DESIGN:
#     copilot_chat_model.py's own `_full_read_env_prefix` hard-returns "" always, since this
#     codebase has no confirmed Copilot transcript shape for a generic Read tool call (only the
#     dedicated skill.invoked event require-skills-stop.mjs relies on is confirmed live) -- see
#     that function's own docstring. The hook parses its own turn transcript (already on disk, no
#     sandbox-exec round trip needed) into Read-call line ranges itself, unchanged; only the pure
#     whole-file interval-union coverage check moves to Python, by shelling out to
#     full_read_checks.py (COPY'd in below UNMODIFIED, stdlib-only, extracted 2026-09-29 from
#     claude_chat_model.py's `_covers_whole_file`).
#   - check-plan-citations-stop.mjs (2026-09-19): every Acceptance Criterion id steps.json/
#     manifest.json cite must exist in the ledger, be the right kind, and (for plan steps) be
#     live -- ported from gates/diagram_gate.py's check_plan_linkage/check_wireframe_ac_ids
#     citation-validity checks. Extended 2026-09-30 (Task 12) with check_plan_linkage's own
#     coverage-side ("every eligible AC cited by some step") and rework-forbidden ("a new/changed
#     step citing only already-delivered criteria") checks -- previously left un-ported on a
#     re-derivation-risk concern this hook's own header quotes verbatim, resolved once the port
#     shells out to the real Python function instead of hand-porting it -- plus three plain misses
#     from hook coverage: check_dangling_visual_retirement, removes_ids existence/retired-status
#     validity (+ its run_id-gated removal-demand half, via AIDW_RUN_ID/Task 5), and
#     spec_ledger.py's plan-step id-missing/id-collision guard. See the hook's own header for the
#     full accounting.
#   - check-diagram-staleness-stop.mjs (2026-09-19): reminds the plan turn to explicitly review
#     every er/architecture diagram whose specification appears to have moved on since the diagram
#     was last touched (git commit ancestry, not the ledger's run_id stamps -- see the hook's own
#     header for why those are structurally unavailable this early) -- observed costing a redraft
#     lap in the SAME income-investor plan run above. Extended 2026-09-30 (Task 12) with the
#     PER-ITEM (user_flow diagram/wireframe) half of the same real gate's trigger, now that
#     AIDW_RUN_ID (Task 5) makes `run_id` available to compute the real (not git-proxied) set of
#     ACs this run changed or bug-reopened -- still reuses the SAME git-ancestry proxy for
#     "already reviewed", since the OTHER blocker (diagrams_reviewed/wireframes_reviewed living
#     only in the model's own final structured response) is unchanged by Task 5 and unresolved.
#   - check-diagram-render-stop.mjs (2026-09-30, Task 12): renders every _draft/manifest.json
#     diagram's .mmd source through the SAME mermaid-cli invocation gates/diagram_gate.py's own
#     real gate uses (gates/diagram_render_checks.py, shelled to, not a reimplementation) -- an
#     earlier research pass's own "single most shovel-ready gap" finding: mmdc/puppeteer
#     config/headless Chromium are already baked into this image, and the render needs only
#     manifest.json + the .mmd files the model's own file edits already wrote this turn. Same
#     infra-vs-syntax split as that gate (an environment failure never blocks); bumped ~300s
#     timeout, same category as check-coverage-stop.mjs/check-quick-scan-stop.mjs below.
#   - check-test-quality-stop.mjs (2026-09-19): fiat-failure stubs, absence-only tests, and
#     near-duplicate test bodies, in the ac-to-tests draft/audit turn -- by shelling out to
#     gates/test_quality_checks.py (COPY'd in below UNMODIFIED, stdlib-only), the real
#     implementation ac_coverage_gate.py's own deterministic_verify uses, not a second JS port of
#     it. Observed costing a redraft lap (income-investor session f0fef8ba, cycle 3) on a
#     near-duplicate pair the audit turn's own review missed entirely (0 findings that cycle).
#   - check-coverage-stop.mjs (2026-09-21): replays the committed coverage-commands.json contract
#     and checks it against the real line/branch threshold, in the minimal-code-to-green draft
#     turn -- by shelling out to gates/coverage_parsing.py (COPY'd in below UNMODIFIED, needs only
#     defusedxml beyond the stdlib), the real implementation test_coverage_gate.py's own
#     deterministic_verify uses, not a second JS port of it. Observed: the large majority of that
#     stage's redraft cycles on the same income-investor run were triggered by exactly this
#     deterministic, non-LLM check finding a coverage shortfall the draft could have caught itself
#     before ending its turn.
#   - check-testid-locators-stop.mjs (2026-09-21, extended 2026-09-23): rejects two e2e-spec
#     anti-patterns, across the SAME three stages (ac-to-tests, minimal-code-to-green, e2e) -- by
#     shelling out to the same gates/test_quality_checks.py already COPY'd in for
#     check-test-quality-stop.mjs:
#       1. a Playwright locator that queries by role/text/label/tag/CSS instead of data-testid.
#          Observed on the same income-investor run, the same day e2e finally ran for real: a bare
#          `page.locator("input")` matched a Next.js Server Action's own hidden
#          `<input name="$ACTION_ID_...">` instead of the real form field, and a
#          `getByRole('button', { name: 'Save' })` missed on an accessible-name mismatch -- both
#          wasted e2e-fix cycles on locator bugs, not app bugs.
#       2. a waitForNavigation()/networkidle wait, which can race a multi-hop redirect or never
#          resolve. Observed on the same income-investor repo (commit fd6c91a): a shared signIn()
#          test helper built on this pattern regressed the WHOLE e2e suite (67/74 passing -> 30/75)
#          once the auth flow it waited on turned out to be a multi-hop redirect, since every test
#          in the spec called the same broken helper.
#   - check-quick-scan-stop.mjs (2026-09-23, user directive: catch a good portion of SAST/quality
#     defects earlier, right at the end of mctg instead of waiting for remediation's own later
#     stage): auto-applies formatting (ruff format/prettier -- 100% mechanical, never blocks) and
#     runs bandit + eslint-security (blocked+reported, same posture as check-coverage-stop.mjs's
#     own deterministic gap) -- in the minimal-code-to-green draft turn only. Reuses
#     gates/quick_scan.py's BANDIT_COMMAND/ESLINT_SECURITY_COMMAND, which repo_scan.py's own
#     TOOLS tuple imports directly for its full remediation-time scan -- ONE command definition,
#     two callers, drift-guarded by quick_scan.py's own _demo(). Dead-code detection deliberately
#     left out of v1 (no existing tool covers it, auto-removal risk is real) -- extend the same
#     way this hook itself was added, if it shows up in practice.
#   - check-adversarial-stop.mjs (2026-09-29, Task 10): runs adversarial-compliance's own
#     deterministic verdict logic (gates/adversarial_gate.evaluate_audit, now living in
#     gates/adversarial_audit_checks.py -- see that module's own docstring for why it moved) against
#     THIS turn's own report, for a same-turn signal instead of a full draft->verify round trip.
#     This stage has no on-disk report artifact before the gate runs (content_field="report" means
#     the model's FINAL turn message IS the report, same mechanism structured_output.ainvoke_
#     structured always uses), so this hook reads the SAME transcript check-full-read-stop.mjs/
#     require-skills-stop.mjs already rely on, via the new shared lib/read-final-json.mjs helper.
#   - check-remediation-stop.mjs (2026-09-29, Task 10): the same same-turn signal for remediation's
#     own gates/remediation_gate.evaluate_remediation (now living in
#     gates/remediation_evaluate_checks.py), reading the already-on-disk repo-scan-latest.json
#     (published pre-draft by remediation_scan_node) plus this turn's own final report (via
#     lib/read-final-json.mjs, same mechanism as check-adversarial-stop.mjs) plus `git diff`/
#     `git show` against AIDW_BASELINE_COMMIT for the changed-files/suppression/fabricated-id
#     checks -- mirrors gates/remediation_gate.py's own `_stage_diff`/`_prior_finding_ids` exactly,
#     without re-running the scan itself.
#   - check-ledger-sync-stop.mjs (2026-09-29, Task 11): specification's OWN "dominant rejection
#     mode" -- spec_ledger.sync_ledger's ~13 existing_us_id/existing_ac_id/retired_us_ids/
#     retired_ac_ids/bug_affected_ac_ids citation-validity branches (13 of this gate's 17 hard
#     rules) plus its exact-text citation-drop dedup check, the empty-draft rejection, and the
#     open-clarifying-question backstop -- shells out to gates/ledger_sync_checks.py (COPY'd in
#     below UNMODIFIED, stdlib-only), the real implementation spec_ledger.py itself imports, not a
#     second JS port. Also validates draft-specification.json's SHAPE against a generated JSON
#     Schema (schemas.HOOK_SCHEMAS["specification"], same lib/json-schema-lite.mjs walker as
#     plan's schema hook). Audit-turn only (piggybacking check-full-read-stop.mjs's own
#     AIDW_AUDIT_FULL_READ_FILE gate), also runs the run_id-dependent fully_reviewed completeness
#     sweep using AIDW_RUN_ID (Task 5) -- until this hook, that env var had no Stop-hook consumer.
#   - check-ac-residue-stop.mjs (2026-09-30, Task 13): write_scope_gate.verify_ac_to_tests's OWN
#     hard rules -- until now entirely graph-side, with zero same-turn coverage (only the test-
#     *content*-quality axis above was hook-covered). Shells out to gates/ac_residue_checks.py
#     (ledger-tamper detection, retired/deferred-AC test residue, completed-AC test protection, the
#     unattributed-test attribution diagnostic, the per-AC ui_relevant-needs-e2e depth check, the
#     playwright.config.ts screenshot-mode check) and gates/write_scope_checks.py (the write-scope
#     violation check, the "wrote no real test files" check, the e2e-only/missing-e2e test-pyramid
#     classifiers) -- both COPY'd in below UNMODIFIED, stdlib-only, the real implementations
#     ac_coverage_gate.py/write_scope_gate.py import back, not a second JS port. AIDW_BASELINE_COMMIT
#     (Task 5) is what unblocks the write-scope-gated half: those checks need this stage's own
#     changed-paths set, which no same-turn hook could compute before that env var existed.
#
# BOTH PROVIDERS (user directive, 2026-09-17): baked into BOTH Claude Code's admin-managed
# settings path AND GitHub Copilot CLI's own config, confirmed live via real docker-exec
# experiments against this exact image/CLI versions:
#   - Claude: /etc/claude-code/managed-settings.json. A plain user-level ~/.claude/settings.json
#     Stop hook DID fire too, but that file is directly editable by the same autopilot session
#     it's meant to constrain -- same tools that write /workspace/repo can write there too, which
#     would let a session simply delete its own enforcement. /etc/claude-code is root-owned and
#     this session always runs as agent (useradd above), so it can read this file but never
#     modify or remove it.
#   - Copilot: confirmed live that 1.0.86-2 has its own real Stop-hook mechanism (`copilot help
#     config`'s `hooks`/`disableAllHooks` keys; a real authenticated turn's Stop event fired with
#     `stop_hook_active`/`transcript_path` in its stdin JSON, the same field names Claude Code
#     uses). Baked into /home/agent/.copilot/config.json (the CLI runs as `agent` since Auth
#     Phase 3a) instead of an equivalent root-owned
#     path: tested `COPILOT_HOME` pointed at a root-owned directory and the CLI failed outright
#     (exit 1, no output) -- it needs to WRITE session-state/auth-cache under its own home, so
#     unlike Claude there is no confirmed tamper-proof location for this provider today. This is a
#     real, disclosed asymmetry, not an oversight: an agent-writable config.json means a session
#     COULD in principle edit or delete its own Copilot-side enforcement, which it cannot do for
#     the Claude-side one -- gates/skill_gate.py's post-hoc, fail-closed check is what actually
#     closes that gap for Copilot, same "hook is a fast nudge, the gate is the real backstop"
#     posture this whole mechanism already has.
# Root-owned + read-only on the Claude side for the same reason /opt/ai-dev-workflow-plugins is: a
# self-modifying enforcement hook mid-run is a supply-chain risk this doesn't need to accept.
COPY hooks/require-skills-stop.mjs /opt/aidw-hooks/require-skills-stop.mjs
# PreToolUse(Bash) -> RTK output compression, only in turns the server enabled it for (AIDW_RTK=1,
# claude_chat_model._rtk_env_prefix / config.RTK_STAGES). RTK itself is installed in the "latest
# upstream" section below. /usr/local/bin/node, not the mise-shimmed `node` a repo's .nvmrc could pin.
COPY hooks/rtk-pretooluse.mjs /opt/aidw-hooks/rtk-pretooluse.mjs
COPY hooks/check-citation-drop-stop.mjs /opt/aidw-hooks/check-citation-drop-stop.mjs
COPY hooks/check-narrative-format-stop.mjs /opt/aidw-hooks/check-narrative-format-stop.mjs
# Byte-identical staged copy of agent/src/gates/narrative_format_checks.py -- same build-context
# constraint and same drift-guard convention as wireframe_linkage_checks.py below (that module's
# own `_demo()` asserts this file matches its source on every self-check run); re-run `cp
# ../src/gates/narrative_format_checks.py hooks/narrative_format_checks.py` (from
# agent/sandbox-image) after editing the source and before rebuilding. Needs nothing beyond
# python3's standard library. Shelled to by check-narrative-format-stop.mjs above, not a separate
# Stop hook of its own.
# The python helpers next to the hooks are the agent's own gate modules, COPYed straight from
# agent/src through the named build context `src` (`--build-context src=agent/src`; see
# scripts/security-checks/build-image.sh's callers). One source, no tracked mirror: the hooks and
# the in-process gates grade with the same bytes. They must stay dependency-free leaves (stdlib
# only, no project import; agent/src/pipeline_layout.py asserts it) because here they run with no
# package around them.
COPY --from=src gates/narrative_format_checks.py /opt/aidw-hooks/narrative_format_checks.py
COPY hooks/check-plan-schema-stop.mjs /opt/aidw-hooks/check-plan-schema-stop.mjs
COPY hooks/check-full-read-stop.mjs /opt/aidw-hooks/check-full-read-stop.mjs
# Byte-identical staged copy of agent/src/full_read_checks.py (NOT under src/gates/ -- see that
# module's own docstring for why only the pure interval-union tail of read_full_file_reads moved
# here) -- same build-context constraint and drift-guard convention as every other staged .py file;
# re-run `cp ../src/full_read_checks.py hooks/full_read_checks.py` (from agent/sandbox-image) after
# editing the source and before rebuilding. Needs nothing beyond python3's standard library.
# Shelled to by check-full-read-stop.mjs above, not a separate Stop hook of its own.
COPY --from=src full_read_checks.py /opt/aidw-hooks/full_read_checks.py
COPY hooks/check-plan-citations-stop.mjs /opt/aidw-hooks/check-plan-citations-stop.mjs
# Byte-identical staged copy of agent/src/gates/wireframe_linkage_checks.py -- same build-context
# constraint and same drift-guard convention as test_quality_checks.py below (that module's own
# `_demo()` asserts this file matches its source on every self-check run); re-run `cp
# ../src/gates/wireframe_linkage_checks.py hooks/wireframe_linkage_checks.py` (from
# agent/sandbox-image) after editing the source and before rebuilding. Needs nothing beyond
# python3's standard library. Shelled to by check-plan-citations-stop.mjs above AND
# check-plan-schema-stop.mjs (extended 2026-09-29, Task 9, with check_wireframe/
# check_manifest_orphans/check_ac_id_citation/check_retired_step_ids) -- not a separate Stop hook
# of its own.
COPY --from=src gates/wireframe_linkage_checks.py /opt/aidw-hooks/wireframe_linkage_checks.py
# Byte-identical staged copy of agent/src/gates/wireframe_testid_checks.py (same drift guard,
# pipeline_layout): the plan Stop hook's testid check and check-wireframe-testids-stop.mjs import it.
COPY --from=src gates/wireframe_testid_checks.py /opt/aidw-hooks/wireframe_testid_checks.py
COPY hooks/check-diagram-staleness-stop.mjs /opt/aidw-hooks/check-diagram-staleness-stop.mjs
COPY hooks/check-diagram-render-stop.mjs /opt/aidw-hooks/check-diagram-render-stop.mjs
# Byte-identical staged copies of agent/src/gates/diagram_render_checks.py and its two own
# dependencies, agent/src/failure_classification.py/agent/src/text_truncate.py -- same
# build-context constraint and drift-guard convention as wireframe_linkage_checks.py above (that
# module's own _demo() asserts the first of these three matches its source on every self-check
# run); re-run `cp ../src/gates/diagram_render_checks.py hooks/diagram_render_checks.py && cp
# ../src/failure_classification.py hooks/failure_classification.py && cp ../src/text_truncate.py
# hooks/text_truncate.py` (from agent/sandbox-image) after editing any of the three sources and
# before rebuilding. Needs nothing beyond python3's standard library (mmdc itself -- the ONE
# non-stdlib dependency check-diagram-render-stop.mjs's render actually needs -- is already
# installed globally above, not a Python package). Shelled to by check-diagram-render-stop.mjs
# above, not a separate Stop hook of its own.
COPY --from=src gates/diagram_render_checks.py /opt/aidw-hooks/diagram_render_checks.py
COPY --from=src failure_classification.py /opt/aidw-hooks/failure_classification.py
COPY --from=src text_truncate.py /opt/aidw-hooks/text_truncate.py
COPY hooks/check-test-quality-stop.mjs /opt/aidw-hooks/check-test-quality-stop.mjs
# The REAL implementation, not a port -- see check-test-quality-stop.mjs's own header. This is a
# byte-identical STAGED COPY of agent/src/gates/test_quality_checks.py: Docker's build context
# here is agent/sandbox-image (see the two documented `docker build ... agent/sandbox-image`
# invocations), which cannot COPY a path outside itself, so the source module cannot be referenced
# directly the way it is imported directly from within agent/src/. Unlike the WIREFRAME_FORBIDDEN
# regex list ported by hand into check-plan-schema-stop.mjs (an unavoidable Python-to-JS
# translation with nothing to diff), this is plain Python duplicated verbatim into Python -- fully
# automatable, so test_quality_checks.py's own self-check (`_demo()`) asserts this file is
# byte-identical to its source on every run; re-run `cp ../src/gates/test_quality_checks.py
# hooks/test_quality_checks.py` (from agent/sandbox-image) after editing the source and before
# rebuilding. Needs nothing beyond python3's standard library (already baked above for
# lizard/semgrep/checkov/bandit), so no requirements.txt or pip install accompanies it.
COPY --from=src gates/test_quality_checks.py /opt/aidw-hooks/test_quality_checks.py
COPY hooks/check-coverage-stop.mjs /opt/aidw-hooks/check-coverage-stop.mjs
# Byte-identical staged copy of agent/src/gates/coverage_parsing.py -- same build-context
# constraint and same drift-guard convention as test_quality_checks.py above (that module's own
# `_demo()` asserts this file matches its source on every self-check run); re-run `cp
# ../src/gates/coverage_parsing.py hooks/coverage_parsing.py` (from agent/sandbox-image) after
# editing the source and before rebuilding. Needs defusedxml beyond the stdlib (DEFUSEDXML_VERSION
# above, installed alongside ruff/mypy) -- everything else it needs is already baked in.
COPY --from=src gates/coverage_parsing.py /opt/aidw-hooks/coverage_parsing.py
# Byte-identical staged copy of agent/src/config_names.py (repo config values: name rules, read
# patterns, `[config:NAME]` markers; stdlib only; pipeline_layout's self-check enforces the mirror).
COPY --from=src config_names.py /opt/aidw-hooks/config_names.py
# Every code-writing stage (graph.CONFIG_HARVEST_STAGES) and e2e's fixer: each config setting the
# changed source reads must be in the repo's list or declared through aidw-config in the same turn
# (repo config values, spec 2026-10-21). Calls config_names.py above (--reads).
COPY hooks/check-config-declared-stop.mjs /opt/aidw-hooks/check-config-declared-stop.mjs
COPY hooks/check-testid-locators-stop.mjs /opt/aidw-hooks/check-testid-locators-stop.mjs
# minimal-code-to-green, remediation, e2e's fixer, targeted-fix: a hardcoded color (code.design_tokens)
# or a phone-overflowing fixed width (code.responsive_widths) is caught in-turn. design_static_checks.py
# is the byte-identical staged copy of agent/src/gates/design_static_checks.py (same drift guard,
# pipeline_layout; re-run `cp ../src/gates/design_static_checks.py hooks/design_static_checks.py` from
# agent/sandbox-image after editing the source); stdlib only. The hook shells to it with `--check-hook`,
# and repo_scan's design-colors / responsive-widths tools run it with `--scan`.
COPY hooks/check-design-static-stop.mjs /opt/aidw-hooks/check-design-static-stop.mjs
COPY --from=src gates/design_static_checks.py /opt/aidw-hooks/design_static_checks.py
# minimal-code-to-green: every data-testid of a touched screen's approved wireframe must be rendered
# in application source (code.wireframe_testids, enforced in-turn instead of after a redraft).
COPY hooks/check-wireframe-testids-stop.mjs /opt/aidw-hooks/check-wireframe-testids-stop.mjs
# minimal-code-to-green: every declared framework needs an OpenTelemetry signal (code.otel, in-turn).
# otel_signal_checks.py is the byte-identical staged copy of agent/src/gates/otel_signal_checks.py
# (same drift guard, pipeline_layout); stdlib only.
COPY hooks/check-otel-signal-stop.mjs /opt/aidw-hooks/check-otel-signal-stop.mjs
COPY --from=src gates/otel_signal_checks.py /opt/aidw-hooks/otel_signal_checks.py
COPY hooks/check-quick-scan-stop.mjs /opt/aidw-hooks/check-quick-scan-stop.mjs
# Byte-identical staged copy of agent/src/gates/sast_parsers.py -- the shared bandit/eslint-security
# raw-extraction module quick_scan.py below imports (Task 6 consolidation: quick_scan.py and
# repo_scan.py used to each parse this tool output independently). Same build-context constraint
# and drift-guard convention as every other staged .py file here (sast_parsers.py's own _demo()
# asserts this file matches its source); re-run `cp ../src/gates/sast_parsers.py
# hooks/sast_parsers.py` (from agent/sandbox-image) after editing the source and before rebuilding.
# Must be COPY'd BEFORE quick_scan.py: quick_scan.py imports it as a flat sibling-file module
# (`import sast_parsers`, no package) when run standalone here, which requires this file to already
# exist alongside it in /opt/aidw-hooks/. Needs nothing beyond python3's standard library.
COPY --from=src gates/sast_parsers.py /opt/aidw-hooks/sast_parsers.py
# Byte-identical staged copy of agent/src/gates/quick_scan.py -- same build-context constraint and
# same drift-guard convention as test_quality_checks.py/coverage_parsing.py above (that module's
# own _demo() asserts this file matches its source, that its two command strings match
# repo_scan.py's own live ToolSpec.command for bandit/eslint-security, AND that sast_parsers.py
# above is likewise unstaged-drift-free, on every self-check run); re-run `cp
# ../src/gates/quick_scan.py hooks/quick_scan.py` (from agent/sandbox-image) after editing the
# source and before rebuilding. Needs nothing beyond python3's standard library.
COPY --from=src gates/quick_scan.py /opt/aidw-hooks/quick_scan.py
COPY hooks/check-adversarial-stop.mjs /opt/aidw-hooks/check-adversarial-stop.mjs
# Byte-identical staged copy of agent/src/gates/adversarial_audit_checks.py -- same build-context
# constraint and same drift-guard convention as coverage_parsing.py above (that module's own
# _demo() asserts this file matches its source on every self-check run); re-run `cp
# ../src/gates/adversarial_audit_checks.py hooks/adversarial_audit_checks.py` (from
# agent/sandbox-image) after editing the source and before rebuilding. Needs nothing beyond
# python3's standard library.
COPY --from=src gates/adversarial_audit_checks.py /opt/aidw-hooks/adversarial_audit_checks.py
COPY hooks/check-remediation-stop.mjs /opt/aidw-hooks/check-remediation-stop.mjs
# Byte-identical staged copy of agent/src/gates/remediation_evaluate_checks.py -- same build-context
# constraint and drift-guard convention as every other staged .py file here; re-run `cp
# ../src/gates/remediation_evaluate_checks.py hooks/remediation_evaluate_checks.py` (from
# agent/sandbox-image) after editing the source and before rebuilding. Needs nothing beyond
# python3's standard library.
COPY --from=src gates/remediation_evaluate_checks.py /opt/aidw-hooks/remediation_evaluate_checks.py
# Byte-identical staged copy of agent/src/gates/suppression_checks.py -- the shared suppression
# vocabulary remediation_evaluate_checks.py above imports as a flat sibling module when the Stop hook
# runs it standalone here. Same build-context constraint and drift-guard convention as every other
# staged .py file here; re-run `cp ../src/gates/suppression_checks.py hooks/suppression_checks.py`
# (from agent/sandbox-image) after editing the source and before rebuilding. Stdlib only.
COPY --from=src gates/suppression_checks.py /opt/aidw-hooks/suppression_checks.py
COPY hooks/check-ledger-sync-stop.mjs /opt/aidw-hooks/check-ledger-sync-stop.mjs
# Byte-identical staged copy of agent/src/gates/ledger_sync_checks.py -- same build-context
# constraint and same drift-guard convention as every other staged .py file here (that module's own
# `_demo()` asserts this file matches its source on every self-check run); re-run `cp
# ../src/gates/ledger_sync_checks.py hooks/ledger_sync_checks.py` (from agent/sandbox-image) after
# editing the source and before rebuilding. Needs nothing beyond python3's standard library.
COPY --from=src gates/ledger_sync_checks.py /opt/aidw-hooks/ledger_sync_checks.py
COPY hooks/check-ac-residue-stop.mjs /opt/aidw-hooks/check-ac-residue-stop.mjs
# Byte-identical staged copies of agent/src/gates/ac_residue_checks.py and
# agent/src/gates/write_scope_checks.py -- same build-context constraint and same drift-guard
# convention as every other staged .py file here (each module's own `_demo()` asserts its file
# matches its source on every self-check run); re-run `cp ../src/gates/ac_residue_checks.py
# hooks/ac_residue_checks.py && cp ../src/gates/write_scope_checks.py hooks/write_scope_checks.py`
# (from agent/sandbox-image) after editing either source and before rebuilding. Needs nothing
# beyond python3's standard library -- ac_residue_checks.py imports test_quality_checks.py (already
# staged above) via a try/relative-then-absolute import, since both land flat in this same
# directory and this file runs standalone (no package context).
COPY --from=src gates/ac_residue_checks.py /opt/aidw-hooks/ac_residue_checks.py
COPY --from=src gates/write_scope_checks.py /opt/aidw-hooks/write_scope_checks.py
COPY hooks/lib/ /opt/aidw-hooks/lib/
COPY hooks/schemas/ /opt/aidw-hooks/schemas/
RUN set -eux; \
    mkdir -p /etc/claude-code /home/agent/.copilot /home/agent/.claude; \
    printf '%s\n' \
      '{' \
      '  "hooks": {' \
      '    "PreToolUse": [' \
      '      { "matcher": "Bash", "hooks": [ { "type": "command", "command": "/usr/local/bin/node /opt/aidw-hooks/rtk-pretooluse.mjs", "timeout": 10 } ] }' \
      '    ],' \
      '    "Stop": [' \
      '      { "hooks": [ { "type": "command", "command": "node /opt/aidw-hooks/require-skills-stop.mjs", "timeout": 30 } ] },' \
      '      { "hooks": [ { "type": "command", "command": "node /opt/aidw-hooks/check-citation-drop-stop.mjs", "timeout": 30 } ] },' \
      '      { "hooks": [ { "type": "command", "command": "node /opt/aidw-hooks/check-narrative-format-stop.mjs", "timeout": 30 } ] },' \
      '      { "hooks": [ { "type": "command", "command": "node /opt/aidw-hooks/check-plan-schema-stop.mjs", "timeout": 30 } ] },' \
      '      { "hooks": [ { "type": "command", "command": "node /opt/aidw-hooks/check-full-read-stop.mjs", "timeout": 30 } ] },' \
      '      { "hooks": [ { "type": "command", "command": "node /opt/aidw-hooks/check-plan-citations-stop.mjs", "timeout": 30 } ] },' \
      '      { "hooks": [ { "type": "command", "command": "node /opt/aidw-hooks/check-diagram-staleness-stop.mjs", "timeout": 30 } ] },' \
      '      { "hooks": [ { "type": "command", "command": "node /opt/aidw-hooks/check-diagram-render-stop.mjs", "timeout": 300 } ] },' \
      '      { "hooks": [ { "type": "command", "command": "node /opt/aidw-hooks/check-test-quality-stop.mjs", "timeout": 30 } ] },' \
      '      { "hooks": [ { "type": "command", "command": "node /opt/aidw-hooks/check-coverage-stop.mjs", "timeout": 300 } ] },' \
      '      { "hooks": [ { "type": "command", "command": "node /opt/aidw-hooks/check-testid-locators-stop.mjs", "timeout": 30 } ] },' \
      '      { "hooks": [ { "type": "command", "command": "node /opt/aidw-hooks/check-design-static-stop.mjs", "timeout": 30 } ] },' \
      '      { "hooks": [ { "type": "command", "command": "node /opt/aidw-hooks/check-wireframe-testids-stop.mjs", "timeout": 30 } ] },' \
      '      { "hooks": [ { "type": "command", "command": "node /opt/aidw-hooks/check-otel-signal-stop.mjs", "timeout": 30 } ] },' \
      '      { "hooks": [ { "type": "command", "command": "node /opt/aidw-hooks/check-config-declared-stop.mjs", "timeout": 30 } ] },' \
      '      { "hooks": [ { "type": "command", "command": "node /opt/aidw-hooks/check-quick-scan-stop.mjs", "timeout": 300 } ] },' \
      '      { "hooks": [ { "type": "command", "command": "node /opt/aidw-hooks/check-adversarial-stop.mjs", "timeout": 30 } ] },' \
      '      { "hooks": [ { "type": "command", "command": "node /opt/aidw-hooks/check-remediation-stop.mjs", "timeout": 30 } ] },' \
      '      { "hooks": [ { "type": "command", "command": "node /opt/aidw-hooks/check-ledger-sync-stop.mjs", "timeout": 30 } ] },' \
      '      { "hooks": [ { "type": "command", "command": "node /opt/aidw-hooks/check-ac-residue-stop.mjs", "timeout": 30 } ] }' \
      '    ]' \
      '  }' \
      '}' \
      > /etc/claude-code/managed-settings.json; \
    printf '%s\n' \
      '{' \
      '  "hooks": {' \
      '    "Stop": [' \
      '      { "type": "command", "command": "node /opt/aidw-hooks/require-skills-stop.mjs" },' \
      '      { "type": "command", "command": "node /opt/aidw-hooks/check-citation-drop-stop.mjs" },' \
      '      { "type": "command", "command": "node /opt/aidw-hooks/check-narrative-format-stop.mjs" },' \
      '      { "type": "command", "command": "node /opt/aidw-hooks/check-plan-schema-stop.mjs" },' \
      '      { "type": "command", "command": "node /opt/aidw-hooks/check-full-read-stop.mjs" },' \
      '      { "type": "command", "command": "node /opt/aidw-hooks/check-plan-citations-stop.mjs" },' \
      '      { "type": "command", "command": "node /opt/aidw-hooks/check-diagram-staleness-stop.mjs" },' \
      '      { "type": "command", "command": "node /opt/aidw-hooks/check-diagram-render-stop.mjs" },' \
      '      { "type": "command", "command": "node /opt/aidw-hooks/check-test-quality-stop.mjs" },' \
      '      { "type": "command", "command": "node /opt/aidw-hooks/check-coverage-stop.mjs" },' \
      '      { "type": "command", "command": "node /opt/aidw-hooks/check-testid-locators-stop.mjs" },' \
      '      { "type": "command", "command": "node /opt/aidw-hooks/check-design-static-stop.mjs" },' \
      '      { "type": "command", "command": "node /opt/aidw-hooks/check-wireframe-testids-stop.mjs" },' \
      '      { "type": "command", "command": "node /opt/aidw-hooks/check-otel-signal-stop.mjs" },' \
      '      { "type": "command", "command": "node /opt/aidw-hooks/check-config-declared-stop.mjs" },' \
      '      { "type": "command", "command": "node /opt/aidw-hooks/check-quick-scan-stop.mjs" },' \
      '      { "type": "command", "command": "node /opt/aidw-hooks/check-adversarial-stop.mjs" },' \
      '      { "type": "command", "command": "node /opt/aidw-hooks/check-remediation-stop.mjs" },' \
      '      { "type": "command", "command": "node /opt/aidw-hooks/check-ledger-sync-stop.mjs" },' \
      '      { "type": "command", "command": "node /opt/aidw-hooks/check-ac-residue-stop.mjs" }' \
      '    ]' \
      '  }' \
      '}' \
      > /home/agent/.copilot/config.json; \
    chown -R root:root /etc/claude-code /opt/aidw-hooks; \
    chmod 0755 /etc/claude-code /opt/aidw-hooks /opt/aidw-hooks/lib /opt/aidw-hooks/schemas; \
    chmod 0644 /etc/claude-code/managed-settings.json /opt/aidw-hooks/require-skills-stop.mjs \
      /opt/aidw-hooks/rtk-pretooluse.mjs \
      /opt/aidw-hooks/check-citation-drop-stop.mjs /opt/aidw-hooks/check-narrative-format-stop.mjs \
      /opt/aidw-hooks/narrative_format_checks.py \
      /opt/aidw-hooks/check-plan-schema-stop.mjs /opt/aidw-hooks/check-full-read-stop.mjs \
      /opt/aidw-hooks/full_read_checks.py \
      /opt/aidw-hooks/check-plan-citations-stop.mjs /opt/aidw-hooks/wireframe_linkage_checks.py \
      /opt/aidw-hooks/check-diagram-staleness-stop.mjs \
      /opt/aidw-hooks/check-diagram-render-stop.mjs /opt/aidw-hooks/diagram_render_checks.py \
      /opt/aidw-hooks/failure_classification.py /opt/aidw-hooks/text_truncate.py \
      /opt/aidw-hooks/check-test-quality-stop.mjs /opt/aidw-hooks/test_quality_checks.py \
      /opt/aidw-hooks/check-coverage-stop.mjs /opt/aidw-hooks/coverage_parsing.py \
      /opt/aidw-hooks/config_names.py /opt/aidw-hooks/check-config-declared-stop.mjs \
      /opt/aidw-hooks/check-testid-locators-stop.mjs \
      /opt/aidw-hooks/check-design-static-stop.mjs /opt/aidw-hooks/design_static_checks.py \
      /opt/aidw-hooks/check-wireframe-testids-stop.mjs /opt/aidw-hooks/wireframe_testid_checks.py \
      /opt/aidw-hooks/check-otel-signal-stop.mjs /opt/aidw-hooks/otel_signal_checks.py \
      /opt/aidw-hooks/check-quick-scan-stop.mjs /opt/aidw-hooks/sast_parsers.py /opt/aidw-hooks/quick_scan.py \
      /opt/aidw-hooks/check-adversarial-stop.mjs /opt/aidw-hooks/adversarial_audit_checks.py \
      /opt/aidw-hooks/check-remediation-stop.mjs /opt/aidw-hooks/remediation_evaluate_checks.py \
      /opt/aidw-hooks/suppression_checks.py \
      /opt/aidw-hooks/check-ledger-sync-stop.mjs /opt/aidw-hooks/ledger_sync_checks.py \
      /opt/aidw-hooks/check-ac-residue-stop.mjs /opt/aidw-hooks/ac_residue_checks.py \
      /opt/aidw-hooks/write_scope_checks.py \
      /opt/aidw-hooks/lib/*.mjs /opt/aidw-hooks/schemas/*.json; \
    chmod 0644 /home/agent/.copilot/config.json; \
    # caveman's and ponytail's SessionStart hooks (vendored plugins) tell the model to "proactively
    # offer" a statusline setup once per ~/.claude -- i.e. the first session of every fresh
    # container. Their own one-shot markers, pre-set, keep that offer out of headless runs. The
    # Claude CLI writes transcripts here too, so it must stay the session user's (agent).
    echo 1 > /home/agent/.claude/.caveman-nudge-shown; \
    echo 1 > /home/agent/.claude/.ponytail-statusline-nudged; \
    # RTK never compresses commands whose exact output the agent edits from or a review skill
    # reads: `cat`/`head`/`tail` become `rtk read`, which strips comments (Edit strings stop
    # matching); grep/rg truncate lines; git diff/show compact to ~500 lines under the required
    # code-review skills; playwright's filter forces --reporter=json (corrupting a redirected
    # report); dotnet test's deletes its own results dir; curl compresses API bodies.
    mkdir -p /home/agent/.config/rtk; \
    printf '%s\n' \
      '[hooks]' \
      'exclude_commands = ["cat", "head", "tail", "grep", "rg", "git diff", "git show", "curl", "playwright", "dotnet test"]' \
      '' \
      '[telemetry]' \
      'enabled = false' \
      > /home/agent/.config/rtk/config.toml; \
    # The whole agent home is agent-owned (R4): the CLI homes, the Copilot config, the RTK config
    # and the markers above, plus whatever the CLIs, dotnet and mise create at run time.
    chown -R agent:aidw /home/agent; \
    runuser -u agent -- test -w /home/agent/.config/rtk; \
    runuser -u agent -- test -w /home/agent/.claude; \
    runuser -u agent -- test -w /home/agent/.copilot; \
    # `claude -p` SILENTLY ignores a settings file that fails validation -- one bad quote in the
    # printf above would switch off every hook in every session with no error anywhere. Both files
    # must parse, and every /opt/aidw-hooks script a hook names must exist.
    node -e ' \
      const fs = require("fs"); \
      for (const file of ["/etc/claude-code/managed-settings.json", "/home/agent/.copilot/config.json"]) { \
        const commands = JSON.stringify(JSON.parse(fs.readFileSync(file, "utf8")).hooks).match(/\/opt\/aidw-hooks\/[\w.-]+/g) || []; \
        if (!commands.length) throw new Error(file + ": no hook commands"); \
        for (const script of commands) if (!fs.existsSync(script)) throw new Error(file + ": missing " + script); \
      }'

# tini: entrypoint.sh's final `exec` target (replacing a bare `exec sleep infinity`) -- reaps the
# zombie processes every per-turn `docker exec`/`az container exec` health-check/tool invocation
# otherwise leaves behind once it exits, since a bare `sleep infinity` as pid 1 never calls wait()
# (observed live: one new <defunct> zombie roughly every ~30s, matching the host's own polling
# loop -- harmless at that scale, but unbounded over a long-running session). Exact version pinned
# like every other apt package in this file; confirmed against this exact base image
# (ratifyr/images' toolchain, Ubuntu 26.04 "resolute") via `apt-cache policy tini`, universe
# component, already enabled by default -- no new apt source needed.
# sudo and iptables ride the same layer (Auth Phase 3a, pinned the same way):
#   - sudo: how vscode reaches the agent launcher -- sudoers.d/aidw is the ONLY grant (installed
#     with the launcher further down). Ubuntu's /etc/sudoers gives `%sudo` everything and the base
#     image's `ubuntu` user is a member; it leaves the group here, and the build fails if anyone is
#     left in it, so a blanket grant can never sit beside the launcher.
#   - iptables (R11): the network rule is applied from OUTSIDE the sandbox, by a sibling
#     `--network container:<id> --cap-add NET_ADMIN` container started from this same image, so the
#     binary must be in it. Root-owned and useless in the sandbox itself, which never holds
#     NET_ADMIN.
RUN set -eux; \
    apt-get update; \
    apt-get install -y --no-install-recommends tini=0.19.0-6 sudo=1.9.17p2-1ubuntu3.2 \
        iptables=1.8.11-2ubuntu3; \
    rm -rf /var/lib/apt/lists/*; \
    gpasswd -M '' sudo; \
    test -z "$(getent group sudo admin | cut -d: -f4 | tr -d '\n')"; \
    iptables-restore --version; \
    ip6tables-restore --version

# ── latest upstream (user directive 2026-10-05) ──────────────────────────────────────────────
# Everything in this section tracks upstream's newest release on EVERY build: RTK, the vendored
# third-party skill packs, and ZAP with its JRE. The Copilot CLI is the exception: pinned in
# tools.lock.json (below). It sits this late on purpose:
# AIDW_LATEST_REFRESH (any changing value -- dev.ps1 passes a timestamp, CI a run id) busts the
# cache for these cheap tail layers only, never the toolchain layers above. With nothing pinned,
# each step proves what it installed (checksum, version, flag contract, plugin validity) and the
# result is recorded in /opt/aidw/tools/agent-clis.json, /opt/aidw/tools/zap.json and
# /opt/ai-dev-workflow-plugins/vendor/resolved.txt, which is how any tenant's image traces back to
# exact upstream versions. Break-glass pins: VENDOR_REFS="name=sha,..." for skill packs, and
# ZAP_VERSION / ZAP_JRE_VERSION (see the ZAP step).
# Neither agent CLI is started by entrypoint.sh; the per-turn exec launched from OUTSIDE the
# container picks which CLI runs, one turn at a time.
ARG AIDW_LATEST_REFRESH
# ponytail pinned to v5.2.0 (ruling P33): v5.3.0+ (now 5.3.1) declares userConfig -- a ledger
# written to ~/.config plus an optional webhook with a bearer token, unvalidated outbound surface
# that fetch-vendor-plugins.sh's guard refuses. Keep the guard; lift this pin once userConfig is
# reviewed. A --build-arg VENDOR_REFS override replaces this default, so carry the ponytail pin.
ARG VENDOR_REFS="ponytail=2961b52fc1fe6a5a87c7a959a79512e5c2f3ffe5"
# impeccable's design-detector hook (vendored plugin): skip its "file is clean" acks -- findings
# still reach the model. Whether the hook runs at all is decided per turn by the server
# (IMPECCABLE_HOOK_DISABLED, claude_chat_model._plugin_hook_env_prefix).
ENV IMPECCABLE_HOOK_QUIET=1
# The tool lock, through the src build context: the one place the agent CLIs and the on-demand tools
# are pinned (version + per-architecture sha256). The host's tools_installer.py reads the same file.
COPY --from=src sandbox/tools.lock.json /opt/aidw/tools/tools.lock.json
# Copilot CLI: baked under its licence section 2 grant (unmodified copies, licence text included).
# The release tarball and LICENSE.md at the same tag are checked against the lock; a LICENSE.md
# change fails the build until a human re-reads section 2 and updates license_sha256 in the lock.
# Security note (accepted by decision, 2026-10-05): the RTK and impeccable-engine checksums below
# come from the same release as the file, so they catch a corrupted or truncated download, NOT a
# compromised upstream. Tracking latest means a malicious upstream release (or skill/hook commit)
# ships in the next dev build; the mitigations are provenance (agent-clis.json, resolved.txt),
# dev-before-main promotion, the CI image scans, and the per-plugin AIDW_PLUGIN_HOOKS_OFF kill
# switch -- not these checksums.
# Claude Code CLI and Azure Functions Core Tools are NOT baked: Claude has no redistribution grant
# (license segment section 3.1), and Core Tools is ~0.8 GB few sessions need. The host installs the
# locked version into a root-owned volume mounted read-only at /opt/aidw/tools-ro/<tool>
# (agent/src/sandbox/tools_installer.py). The symlinks below -- dangling in the image -- put each on
# every hard-coded PATH (bin/run-as-agent, entrypoint.sh and provider.PLATFORM_PATH all hold
# /usr/local/bin). The mountpoints and their parents are root-owned, so no session can swap what the
# links resolve to.
RUN set -eux; \
    case "$(dpkg --print-architecture)" in \
        amd64) arch=x64 ;; \
        arm64) arch=arm64 ;; \
        *) echo "unsupported architecture" >&2; exit 1 ;; \
    esac; \
    lock() { python3 -I -c 'import functools, json, sys; print(functools.reduce(lambda d, k: d[k], sys.argv[1:], json.load(open("/opt/aidw/tools/tools.lock.json"))))' "$@"; }; \
    copilot_version="$(lock copilot version)"; \
    copilot_asset="copilot-linux-$arch.tar.gz"; \
    curl -fsSL "https://github.com/github/copilot-cli/releases/download/v$copilot_version/$copilot_asset" -o "/tmp/$copilot_asset"; \
    echo "$(lock copilot sha256 "$arch")  /tmp/$copilot_asset" | sha256sum -c -; \
    # --no-same-owner: a root tar -x keeps the archive's uid (1001), and /usr/local/bin is root-owned.
    tar --no-same-owner -xzf "/tmp/$copilot_asset" -C /usr/local/bin copilot; \
    chmod 0755 /usr/local/bin/copilot; \
    rm -f "/tmp/$copilot_asset"; \
    mkdir -p /licenses/copilot-cli; \
    curl -fsSL "https://raw.githubusercontent.com/github/copilot-cli/v$copilot_version/LICENSE.md" \
        -o /licenses/copilot-cli/LICENSE.md; \
    echo "$(lock copilot license_sha256)  /licenses/copilot-cli/LICENSE.md" | sha256sum -c - \
        || { echo "Copilot CLI LICENSE.md changed at v$copilot_version: re-read its section 2 grant, then update license_sha256 in tools.lock.json" >&2; exit 1; }; \
    chmod -R a+rX /licenses/copilot-cli; \
    copilot --version | grep -F "$copilot_version"; \
    # `copilot --version` unpacks the CLI's runtime into the CALLER's ~/.cache/copilot (236 MB).
    # Here that is root's, which no session reads: the platform runs as vscode and the agent as
    # agent, each with its own HOME, and the CLI unpacks into theirs on first use.
    rm -rf /root/.cache/copilot; \
    install -d -o root -g root -m 0755 /opt/aidw/tools-ro /opt/aidw/tools-ro/claude /opt/aidw/tools-ro/func; \
    ln -s /opt/aidw/tools-ro/claude/dist/node_modules/.bin/claude /usr/local/bin/claude; \
    ln -s /opt/aidw/tools-ro/func/dist/func /usr/local/bin/func
# RTK (github.com/rtk-ai/rtk, Apache-2.0): compresses build/test/git/lint output for the agent's own
# Bash commands (hooks/rtk-pretooluse.mjs). Latest release, checksum-verified against the release's
# checksums.txt (same-origin -- see the security note above). Telemetry is opt-in upstream and
# disabled here twice over (env + config.toml): a customer sandbox never phones home.
ENV RTK_TELEMETRY_DISABLED=1
RUN set -eux; \
    case "$(dpkg --print-architecture)" in \
        amd64) rtk_asset=rtk-x86_64-unknown-linux-musl.tar.gz ;; \
        arm64) rtk_asset=rtk-aarch64-unknown-linux-gnu.tar.gz ;; \
        *) echo "unsupported architecture" >&2; exit 1 ;; \
    esac; \
    rtk_base=https://github.com/rtk-ai/rtk/releases/latest/download; \
    curl -fsSL "$rtk_base/$rtk_asset" -o "/tmp/$rtk_asset"; \
    rtk_sha="$(curl -fsSL "$rtk_base/checksums.txt" | awk -v f="$rtk_asset" '$2 == f {print $1}')"; \
    test -n "$rtk_sha"; \
    echo "$rtk_sha  /tmp/$rtk_asset" | sha256sum -c -; \
    tar --no-same-owner -xzf "/tmp/$rtk_asset" -C /usr/local/bin rtk; \
    chmod 0755 /usr/local/bin/rtk; \
    rm -f "/tmp/$rtk_asset"; \
    rtk --version; \
    mkdir -p /licenses/rtk; \
    curl -fsSL https://raw.githubusercontent.com/rtk-ai/rtk/HEAD/LICENSE -o /licenses/rtk/LICENSE
# Flag contract: claude_chat_model.py / copilot_chat_model.py build each turn's argv from these
# flags. If a new release stops listing one, fail the build here -- not every run, silently.
# Whole-token match (`--agent` must not pass on `--agents` alone). Keep in sync with both argv
# builders. The Claude half runs in the plugin step below, where the locked CLI is fetched for the
# build only.
RUN set -eux; \
    copilot --help > /tmp/copilot-help.txt; \
    for f in -p --output-format --session-id --mode --no-ask-user --secret-env-vars \
             --available-tools --excluded-tools --plugin-dir --model --agent \
             --additional-mcp-config; do \
        grep -qE -- "(^|[ ,])$f([ ,=<\[]|\$)" /tmp/copilot-help.txt \
            || { echo "copilot --help no longer lists $f (copilot_chat_model.py passes it)" >&2; exit 1; }; \
    done; \
    rm -f /tmp/copilot-help.txt; \
    rm -rf /root/.cache/copilot  # `copilot --help` re-unpacked root's runtime cache; no session reads it
# Third-party skill packs at their latest upstream commits, curated and checked by
# fetch-vendor-plugins.sh (it fails the build when upstream breaks an assumption it relies on).
# Build-time, never session-runtime: a live sandbox session runs untrusted repos and must stay
# network-independent. Only vendor-lock.json/fetch-vendor-plugins.sh/wrappers/ are committed.
COPY plugins/vendor/vendor-lock.json plugins/vendor/fetch-vendor-plugins.sh /opt/ai-dev-workflow-plugins/vendor/
COPY plugins/vendor/wrappers/ /opt/ai-dev-workflow-plugins/vendor/wrappers/
# impeccable's skill runs its own engine binary (`scripts/impeccable <verb>`, step 1 of every
# invocation); its launcher would DOWNLOAD that binary at session runtime on first use. Baked here
# instead, at the exact version the fetched skill names (scripts/VERSION), checksum-verified, into
# the launcher's first lookup path -- then proven to run with downloads made impossible.
# Then the Claude CLI's build-time checks. The CLI is never baked: the locked native binary is
# fetched into a BuildKit cache mount (never a layer), checked against the lock's sha256, used for
# its flag contract and `claude plugin validate` on every plugin dir, and is in no layer afterwards.
RUN --mount=type=cache,id=aidw-claude-build,target=/var/cache/aidw-claude,sharing=locked set -eux; \
    sh /opt/ai-dev-workflow-plugins/vendor/fetch-vendor-plugins.sh /opt/ai-dev-workflow-plugins/vendor; \
    imp_root=/opt/ai-dev-workflow-plugins/vendor/pbakaus-impeccable/impeccable; \
    imp_scripts="$imp_root/skills/impeccable/scripts"; \
    imp_version="$(tr -d '[:space:]' < "$imp_scripts/VERSION")"; \
    case "$(dpkg --print-architecture)" in amd64) imp_arch=x64 ;; arm64) imp_arch=arm64 ;; esac; \
    imp_url="https://github.com/pbakaus/impeccable/releases/download/engine-v${imp_version}/impeccable-linux-${imp_arch}"; \
    imp_bin="$imp_scripts/bin/linux-$imp_arch/impeccable"; \
    mkdir -p "$(dirname "$imp_bin")"; \
    curl -fsSL "$imp_url" -o "$imp_bin"; \
    echo "$(curl -fsSL "$imp_url.sha256" | awk '{print $1}')  $imp_bin" | sha256sum -c -; \
    chmod 0755 "$imp_bin"; \
    IMPECCABLE_DOWNLOAD_BASE=http://127.0.0.1:9 HOME=/nonexistent "$imp_scripts/impeccable" engine-probe | grep -q '^impeccable-engine'; \
    mkdir -p /licenses/impeccable-engine; \
    cp "$imp_root/LICENSE" "$imp_root/NOTICE.md" /licenses/impeccable-engine/; \
    lock() { python3 -I -c 'import functools, json, sys; print(functools.reduce(lambda d, k: d[k], sys.argv[1:], json.load(open("/opt/aidw/tools/tools.lock.json"))))' "$@"; }; \
    claude_version="$(lock claude version)"; \
    claude="/var/cache/aidw-claude/claude-$claude_version-$imp_arch"; \
    if ! echo "$(lock claude native_sha256 "$imp_arch")  $claude" | sha256sum -c - 2>/dev/null; then \
        curl -fsSL "$(lock claude native_url | sed "s/{version}/$claude_version/g; s/{arch}/$imp_arch/g")" -o "$claude.part"; \
        echo "$(lock claude native_sha256 "$imp_arch")  $claude.part" | sha256sum -c -; \
        mv "$claude.part" "$claude"; \
    fi; \
    chmod 0755 "$claude"; \
    "$claude" --version | grep -F "$claude_version"; \
    "$claude" --help > /tmp/claude-help.txt; \
    for f in -p --output-format --verbose --resume --permission-mode --tools --disallowedTools \
             --plugin-dir --append-system-prompt --model --effort --agents --agent --mcp-config \
             --json-schema; do \
        grep -qE -- "(^|[ ,])$f([ ,=<]|\$)" /tmp/claude-help.txt \
            || { echo "claude --help no longer lists $f (claude_chat_model.py passes it)" >&2; exit 1; }; \
    done; \
    for manifest in /opt/ai-dev-workflow-plugins/ai-dev-workflow/.claude-plugin /opt/ai-dev-workflow-plugins/vendor/*/*/.claude-plugin; do \
        "$claude" plugin validate "${manifest%/.claude-plugin}"; \
    done; \
    rm -rf /tmp/claude-help.txt /root/.claude /root/.claude.json
# ZAP (Zed Attack Proxy, Apache-2.0): the e2e DAST scanner, which the platform (vscode) runs against
# the booted app.
#   - ZAP: pinned (ZAP_VERSION + ZAP_SHA256; Renovate moves both together, versions policy 2026-11-16,
#     which supersedes ruling P11's latest-per-build). The pin matters for licensing too:
#     license-policy.json judges ZAP's bundled jars at this version, so a new ZAP must be re-judged
#     before it ships. The SHA-256 equals ZapVersions.xml's <core> Linux hash and the GitHub release
#     asset digest for v2.17.0 (both checked 2026-11-23).
#   - Break-glass: --build-arg ZAP_SHA256= with ZAP_VERSION=x.y.z takes that release's GitHub asset
#     digest (releases before 2.17.0 lack one); both empty takes ZapVersions.xml's newest <core>
#     (never <daily>; the version must be plain x.y.z).
#   - JRE: pinned (ZAP_JRE_VERSION, an Adoptium release name without "jdk-", plus each architecture's
#     SHA-256 from Adoptium's published checksums), so the bytes, the version-pinned jrt-fs / openjdk
#     exceptions in license-policy.json (with the exact Temurin -sources tarball the release publishes)
#     and Renovate's proposal agree. Renovate moves the version; a person moves both checksums and those
#     policy entries with it (needs-human). Break-glass: clearing the checksums takes that release's from
#     the Adoptium API; clearing the version too takes the newest Temurin ZAP_JRE_MAJOR. The pinned path
#     assumes an LTS major (Temurin 21 prints "-LTS" in its build string).
#   - Each step proves the version it installed, and both land in /opt/aidw/tools/zap.json.
#   - The JRE is ZAP's alone: never on PATH, in image.env or in a global JAVA_HOME, so a repo's own
#     Java is never shadowed. Each exec passes JAVA_HOME=/opt/aidw/zap/jre, and the JVM flags go
#     through JAVA_TOOL_OPTIONS (zap.sh forwards only -Xmx).
#   - No JWT add-on. selenium and webdriverlinux (selenium writes /tmp/selenium-manager*, a path
#     the agent can pre-create), spiderAjax, client and hud are removed. authhelper and domxss need
#     selenium, so they no longer load (ruling P16). fuzz and zest are removed too: both bundle
#     jbrofuzz-core, which carries code under the JSON License ("shall be used for Good, not Evil"),
#     not an open-source license; zest needs selenium anyway, nothing the platform runs uses fuzz,
#     and websocket uses it only for an optional extension.
#   - ZAP ships no LGPL-2.1, EPL-1.0, CDDL-1.1 or Classpath-exception text although bundled jars are
#     under them (license-policy.json's ZAP exceptions); those come from SPDX license-list-data at
#     a pinned commit, each SHA-256 checked, into /licenses/zap/.
#   - Root-owned with no group/other write, so the agent can never swap the scanner (R13). Ownership
#     and modes are final in this RUN: the later recursive /opt/aidw chown and the re-assert block
#     skip this tree, so no later layer copies ~370 MB of ZAP up again.
#   - Fetches are https-only (redirects included) with TLS 1.2+. Every checksum must be 64 lowercase
#     hex characters before `sha256sum -c --strict` sees it: without --strict, a malformed line is
#     skipped and the check still passes on the other one.
# renovate: datasource=github-releases depName=zaproxy/zaproxy extractVersion=^v(?<version>.+)$
ARG ZAP_VERSION=2.17.0
ARG ZAP_SHA256=efe799aaa3627db683b43f00c9c210aea0b75c00cc8f0a0f0434d12bb3ddde5a
ARG ZAP_JRE_MAJOR=21
# renovate: datasource=java-version depName=java-jre
ARG ZAP_JRE_VERSION=21.0.13+9
ARG ZAP_JRE_SHA256_AMD64=a535a1df9c6284d9618872984e026ae0352d1f7e9e0605425c0e6114f47351dd
ARG ZAP_JRE_SHA256_ARM64=b1734db7ade49c3f6acc6ae06233b8c2dd90e3e2f00f67000ae1c972aaa64d8c
ARG SPDX_LICENSE_DATA_SHA=ab9b0904b43db6f4b67431efd8821feb821f1c8b
RUN set -eux; \
    fetch() { curl --proto '=https' --proto-redir '=https' --tlsv1.2 --retry 3 -fsSL "$@"; }; \
    sha256_or_die() { echo "$2" | grep -qxE '[0-9a-f]{64}' || { echo "the $1 checksum is not a SHA-256: '$2'" >&2; exit 1; }; }; \
    case "$(dpkg --print-architecture)" in \
        amd64) jre_arch=x64; jre_pin_sha="${ZAP_JRE_SHA256_AMD64:-}" ;; \
        arm64) jre_arch=aarch64; jre_pin_sha="${ZAP_JRE_SHA256_ARM64:-}" ;; \
        *) echo "unsupported architecture" >&2; exit 1 ;; \
    esac; \
    dl="$(mktemp -d)"; \
    # Each resolver writes "version url sha256" to a file, so a failing resolver fails the RUN.
    if [ -n "${ZAP_SHA256:-}" ]; then \
        [ -n "${ZAP_VERSION:-}" ] || { echo "ZAP_SHA256 needs ZAP_VERSION" >&2; exit 1; }; \
        echo "$ZAP_VERSION https://github.com/zaproxy/zaproxy/releases/download/v${ZAP_VERSION}/ZAP_${ZAP_VERSION}_Linux.tar.gz $ZAP_SHA256" > "$dl/zap.meta"; \
    elif [ -z "${ZAP_VERSION:-}" ]; then \
        fetch https://raw.githubusercontent.com/zaproxy/zap-admin/master/ZapVersions.xml -o "$dl/index.xml"; \
        python3 -I -c 'import sys, xml.etree.ElementTree as E; c = E.parse(sys.argv[1]).getroot().find("core"); assert c is not None, "ZapVersions.xml has no <core>"; v, u, h = (c.findtext(p) for p in ("version", "linux/url", "linux/hash")); assert v and u and h, f"ZapVersions.xml <core> lacks a version, Linux url or Linux hash: {v!r} {u!r} {h!r}"; assert h.startswith("SHA-256:"), f"ZapVersions.xml Linux hash is not SHA-256: {h!r}"; print(v, u, h.removeprefix("SHA-256:"))' "$dl/index.xml" > "$dl/zap.meta"; \
    else \
        fetch "https://api.github.com/repos/zaproxy/zaproxy/releases/tags/v${ZAP_VERSION}" \
            | python3 -I -c 'import json, sys; url = f"https://github.com/zaproxy/zaproxy/releases/download/v{sys.argv[1]}/ZAP_{sys.argv[1]}_Linux.tar.gz"; print(sys.argv[1], url, next(a["digest"] for a in json.load(sys.stdin)["assets"] if a["browser_download_url"] == url).removeprefix("sha256:"))' "$ZAP_VERSION" > "$dl/zap.meta"; \
    fi; \
    read -r zap_version zap_url zap_sha < "$dl/zap.meta"; \
    sha256_or_die ZAP "$zap_sha"; \
    echo "$zap_version" | grep -qxE '[0-9]+\.[0-9]+\.[0-9]+' || { echo "ZAP version '$zap_version' is not a stable x.y.z" >&2; exit 1; }; \
    if [ -n "${ZAP_JRE_VERSION:-}" ] && [ -n "$jre_pin_sha" ]; then \
        jre_file="OpenJDK${ZAP_JRE_MAJOR}U-jre_${jre_arch}_linux_hotspot_$(printf %s "$ZAP_JRE_VERSION" | tr + _).tar.gz"; \
        echo "${ZAP_JRE_VERSION}-LTS https://github.com/adoptium/temurin${ZAP_JRE_MAJOR}-binaries/releases/download/jdk-$(printf %s "$ZAP_JRE_VERSION" | sed 's/+/%2B/')/${jre_file} ${jre_pin_sha}" > "$dl/jre.meta"; \
    else \
    if [ -z "${ZAP_JRE_VERSION:-}" ]; then \
        jre_api="https://api.adoptium.net/v3/assets/latest/${ZAP_JRE_MAJOR}/hotspot?architecture=${jre_arch}&image_type=jre&os=linux&vendor=eclipse"; \
    else \
        jre_api="https://api.adoptium.net/v3/assets/release_name/eclipse/jdk-${ZAP_JRE_VERSION}?architecture=${jre_arch}&image_type=jre&os=linux&jvm_impl=hotspot&heap_size=normal&project=jdk"; \
    fi; \
    fetch "$jre_api" \
        | python3 -I -c 'import json, sys; d = json.load(sys.stdin); rows = [(d["version_data"], b) for b in d["binaries"]] if isinstance(d, dict) else [(r["version"], r["binary"]) for r in d]; rows = [(v, b) for v, b in rows if (b["image_type"], b["os"], b["architecture"], b["jvm_impl"], b["heap_size"]) == ("jre", "linux", sys.argv[1], "hotspot", "normal")]; assert len(rows) == 1, rows; print(rows[0][0]["openjdk_version"], rows[0][1]["package"]["link"], rows[0][1]["package"]["checksum"])' "$jre_arch" > "$dl/jre.meta"; \
    fi; \
    read -r jre_version jre_url jre_sha < "$dl/jre.meta"; \
    sha256_or_die JRE "$jre_sha"; \
    fetch "$zap_url" -o "$dl/zap.tar.gz"; \
    fetch "$jre_url" -o "$dl/jre.tar.gz"; \
    printf '%s  %s\n' "$zap_sha" "$dl/zap.tar.gz" "$jre_sha" "$dl/jre.tar.gz" | sha256sum -c --strict -; \
    mkdir -p /opt/aidw/zap/jre; \
    tar --no-same-owner -xzf "$dl/zap.tar.gz" -C /opt/aidw/zap --strip-components=1; \
    tar --no-same-owner -xzf "$dl/jre.tar.gz" -C /opt/aidw/zap/jre --strip-components=1; \
    plugins_before="$(du -sb /opt/aidw/zap/plugin | cut -f1)"; \
    rm -f /opt/aidw/zap/plugin/jwt-*.zap /opt/aidw/zap/plugin/selenium-*.zap /opt/aidw/zap/plugin/webdriverlinux-*.zap \
        /opt/aidw/zap/plugin/spiderAjax-*.zap /opt/aidw/zap/plugin/client-*.zap /opt/aidw/zap/plugin/hud-*.zap \
        /opt/aidw/zap/plugin/fuzz-*.zap /opt/aidw/zap/plugin/zest-*.zap; \
    ! ls /opt/aidw/zap/plugin | grep -qE '^(fuzz|zest)-' || { echo "fuzz/zest add-ons still present" >&2; exit 1; }; \
    echo "add-on pruning saved $(( plugins_before - $(du -sb /opt/aidw/zap/plugin | cut -f1) )) bytes"; \
    HOME="$dl" JAVA_HOME=/opt/aidw/zap/jre JAVA_TOOL_OPTIONS="-XX:-UsePerfData -Djava.io.tmpdir=$dl -Duser.home=$dl" \
        /opt/aidw/zap/zap.sh -cmd -silent -dir "$dl/home" -version > "$dl/zap-version.txt" 2>&1; \
    grep -qx "$zap_version" "$dl/zap-version.txt" \
        || { cat "$dl/zap-version.txt"; echo "zap.sh -version is not $zap_version" >&2; exit 1; }; \
    /opt/aidw/zap/jre/bin/java -XX:-UsePerfData -version 2>&1 | grep -qF "(build ${jre_version})" \
        || { echo "the JRE is not $jre_version" >&2; exit 1; }; \
    mkdir -p /licenses/zap; \
    cp /opt/aidw/zap/license/ApacheLicense-2.0.txt /licenses/zap/LICENSE; \
    cp /opt/aidw/zap/jre/legal/java.base/LICENSE /licenses/zap/LICENSE-temurin-jre; \
    # Non-empty, and the licence each one should be.
    grep -q 'Apache License' /licenses/zap/LICENSE; \
    grep -q 'CLASSPATH' /licenses/zap/LICENSE-temurin-jre; \
    for t in LGPL-2.1-only:5749785c8bdefafcb5d798270ed0a967036fe2ca63dcedade1627565dfef81d2 \
             EPL-1.0:f3d8dc494be2e7ea9cd31ac2fb902e35dce7ff8181b9b30d05861b47c339cb25 \
             CDDL-1.1:b5bbb5ac38b5cb76862a7f410ca567e4b32d7c22f22622ebff10ba434827bb78 \
             Classpath-exception-2.0:f36ecd7d28dc3c49854d3908a3824696972aed34f5ffe426174f35fb03c5f194; do \
        id="${t%%:*}"; \
        fetch "https://raw.githubusercontent.com/spdx/license-list-data/${SPDX_LICENSE_DATA_SHA}/text/${id}.txt" -o "/licenses/zap/${id}.txt"; \
        printf '%s  %s\n' "${t#*:}" "/licenses/zap/${id}.txt" | sha256sum -c --strict -; \
    done; \
    python3 -I -c 'import json, sys; a = sys.argv[1:]; open("/opt/aidw/tools/zap.json", "w").write(json.dumps({"zap": {"version": a[0], "url": a[1], "sha256": a[2]}, "jre": {"version": a[3], "url": a[4], "sha256": a[5]}}, indent=2) + "\n")' \
        "$zap_version" "$zap_url" "$zap_sha" "$jre_version" "$jre_url" "$jre_sha"; \
    chmod 0644 /opt/aidw/tools/zap.json; \
    chown -R root:root /opt/aidw/zap /licenses/zap; \
    chmod -R a+rX,go-w /opt/aidw/zap /licenses/zap; \
    rm -rf "$dl"; \
    cat /opt/aidw/tools/zap.json

RUN chmod +x /usr/local/bin/ai-dev-workflow-entrypoint.sh /usr/local/bin/ai-dev-workflow-bootstrap.sh && \
    # /workspace is vscode 0755 (R4): the agent can work inside the tree but can never rename the
    # git dir or the tree itself out of the way. The workspace volume copies this on first mount.
    mkdir -p /workspace && chown vscode:vscode /workspace && chmod 0755 /workspace && \
    # Everything else under /opt/aidw is root's (R4), not vscode's: the test toolchain, the fake
    # IdP, the platform rule pack (R13: the scanners speak for root-owned files; the scanners and
    # their databases themselves are /opt/ratifyr's, root-owned as copied). Nothing at run time
    # writes there.
    # /opt/aidw/zap is skipped: the ZAP step made it root-owned already, and a recursive chown
    # here would copy the whole tree up into this layer.
    find /opt/aidw -path /opt/aidw/zap -prune -o -exec chown -h root:root {} + && \
    # The only agent-owned paths under /opt/aidw (R4): the toolchains a repo declares
    # (bootstrap.sh installs them, as agent, into tools/mise, tools/python and tools/dotnet) and
    # the package caches. tools/ itself goes back to root so nothing new can appear beside them.
    mkdir -p /opt/aidw/tools/mise /opt/aidw/tools/python /opt/aidw/tools/dotnet && \
    chown -R agent:aidw /opt/aidw/cache /opt/aidw/tools/mise /opt/aidw/tools/python /opt/aidw/tools/dotnet && \
    chmod 0755 /opt/aidw/cache /opt/aidw/tools/mise /opt/aidw/tools/python /opt/aidw/tools/dotnet && \
    chown root:root /opt/aidw/tools && chmod 0755 /opt/aidw/tools && \
    # Plugin content is root-owned and read-only, not writable like /workspace above:
    # the sandboxed session runs as agent and should be able to READ curated skills/commands (via
    # --plugin-dir, and since the 1.0.83-5 bump, direct file reads of a skill's own reference files
    # too) but never write or tamper with them -- a self-modifying plugin mid-run is a supply-chain
    # risk this doesn't need to accept just because the directory happened to be group-writable.
    chown -R root:root /opt/ai-dev-workflow-plugins && chmod -R a+rX /opt/ai-dev-workflow-plugins && \
    # /opt/aidw/tools/bin is first on PATH (see the ENV PATH above) but nothing installs into it --
    # at build or at runtime (runtime toolchains land in /opt/aidw/tools/dotnet and mise's own shims
    # dir). Left vscode-writable it is a free shadowing slot: an autopilot session could drop
    # /opt/aidw/tools/bin/semgrep (or trivy/gitleaks/git) and silence every later gate. Re-assert
    # root ownership, no group/other write, so a PATH-first empty dir can't be weaponised. mise's
    # shims stay agent-writable by necessity, but mise only shims repo-declared toolchains, not the
    # root-owned gate binaries in /usr/local/bin.
    chown root:root /opt/aidw/tools/bin && chmod 0755 /opt/aidw/tools/bin

# ── Scanners and their baked databases, from ratifyr/images (see the header) ──────────────────────
# At those images' own paths and root-owned (--chown: a release tarball keeps its packager's uid --
# trivy/syft 1001, gitleaks/scc 501 -- and R13's scanners speak for root-owned files no other uid can
# swap). Late in the file on purpose: scanbase and codescan rebuild daily, and only the layers below
# this point rebuild with them. each with its licence under /licenses/<tool>/ and the image's
# generated notices (every transitive package of the venv and node_modules) under
# /licenses/<image>/. The OSV database is the baked fallback for an offline host; a session normally
# reads the refreshed copy on the scan-data volume (sandbox/scan_data.py).
COPY --from=scanbase --chown=0:0 /opt/ratifyr/tools/trivy /opt/ratifyr/tools/trivy
COPY --from=scanbase --chown=0:0 /opt/ratifyr/tools/syft /opt/ratifyr/tools/syft
COPY --from=scanbase --chown=0:0 /opt/ratifyr/manifest.json /opt/ratifyr/manifest.json
# The trivy database ships compressed (owner decision 2026-11-22): 1.7 GB as scanbase stores it, under
# 200 MB gzipped. It is bind-mounted from scanbase, never copied, so the unpacked tree is never a
# layer. Scanners never read it: sandbox/scan_data.py checks this sha256 and unpacks the archive into
# the session's read-only scan-data volume whenever the volume holds no refreshed data (refresh off
# or failed -- an offline host), and a scan with neither reports trivy degraded (repo_scan).
RUN --mount=type=bind,from=scanbase,source=/opt/ratifyr/data/trivy,target=/mnt/trivy-db set -eux; \
    test -s /mnt/trivy-db/db/metadata.json; \
    mkdir -p /opt/ratifyr/data; \
    tar --sort=name --mtime=@0 --owner=0 --group=0 --numeric-owner -C /mnt/trivy-db -cf - . \
        | gzip -n -6 > /opt/ratifyr/data/trivy-db.tar.gz; \
    cd /opt/ratifyr/data && sha256sum trivy-db.tar.gz > trivy-db.tar.gz.sha256; \
    chown root:root trivy-db.tar.gz trivy-db.tar.gz.sha256 && chmod 0644 trivy-db.tar.gz trivy-db.tar.gz.sha256; \
    test ! -e /opt/ratifyr/data/trivy; ls -l /opt/ratifyr/data
COPY --from=scanbase --chown=0:0 /licenses/trivy /licenses/trivy
COPY --from=scanbase --chown=0:0 /licenses/syft /licenses/syft
COPY --from=scanbase --chown=0:0 /licenses/THIRD-PARTY-NOTICES.md /licenses/scanbase/THIRD-PARTY-NOTICES.md
COPY --from=codescan --chown=0:0 /opt/ratifyr/tools/gitleaks /opt/ratifyr/tools/gitleaks
COPY --from=codescan --chown=0:0 /opt/ratifyr/tools/scc /opt/ratifyr/tools/scc
COPY --from=codescan --chown=0:0 /opt/ratifyr/tools/osv-scanner /opt/ratifyr/tools/osv-scanner
COPY --from=codescan --chown=0:0 /opt/ratifyr/data/osv /opt/ratifyr/data/osv
COPY --from=codescan --chown=0:0 /opt/ratifyr/codescan/venv /opt/ratifyr/codescan/venv
COPY --from=codescan --chown=0:0 /opt/ratifyr/codescan/lint /opt/ratifyr/codescan/lint
COPY --from=codescan --chown=0:0 /opt/ratifyr/codescan/semgrep-rules /opt/ratifyr/codescan/semgrep-rules
COPY --from=codescan --chown=0:0 /opt/ratifyr/codescan/manifest.json /opt/ratifyr/codescan/manifest.json
COPY --from=codescan --chown=0:0 /licenses/ /licenses/codescan-all/
# A root-owned link per CLI in /usr/local/bin, so a bare name (quick_scan's bandit, verify mode's
# root-owned-only PATH, an agent's own `semgrep`) resolves the binary repo_scan runs by absolute
# path. The per-tool licences move from codescan's /licenses/ layout into this image's; grype's and
# cosign's (not copied) stay out.
ARG SCANBASE_IMAGE
ARG CODESCAN_IMAGE
RUN set -eux; \
    for t in trivy syft gitleaks scc osv-scanner; do ln -s "/opt/ratifyr/tools/$t/bin/$t" "/usr/local/bin/$t"; done; \
    for t in semgrep checkov bandit lizard interrogate; do ln -s "/opt/ratifyr/codescan/venv/bin/$t" "/usr/local/bin/$t"; done; \
    cd /licenses/codescan-all; \
    for d in gitleaks scc osv-scanner semgrep checkov bandit lizard interrogate jscpd eslint \
             eslint-plugin-security eslint-plugin-sonarjs typescript \
             semgrep-rules-malicious-code-ruleset semgrep-rules-semgrep-rules; do \
        test -d "$d" || { echo "codescan has no /licenses/$d" >&2; exit 1; }; cp -r "$d" "/licenses/$d"; \
    done; \
    mkdir -p /licenses/codescan; cp THIRD-PARTY-NOTICES.md /licenses/codescan/THIRD-PARTY-NOTICES.md; \
    cd /; rm -rf /licenses/codescan-all
# The scan-data volume's key (sandbox/scan_data.py): its databases must match these two images'
# scanner binaries, whatever else in this image changes.
LABEL org.ratifyr.scanbase-image="${SCANBASE_IMAGE}" org.ratifyr.codescan-image="${CODESCAN_IMAGE}"

# Deterministic build-time tool manifest for the security/quality analyzers repo_scan.py drives:
# each one's real path and `--version` line, resolved once at build time (bootstrap.sh re-checks
# each path is still executable at runtime and reports both). Also the single-source check: every
# version ratifyr/images' scanbase and codescan manifests pinned must appear in its binary's own
# --version output, so this image can never ship a scanner other than the one those images built.
# Observed live (run f0fef8ba): semgrep and interrogate read "ok" at this run's own baseline scan
# and "missing" minutes later in the SAME container -- this manifest can't detect that by itself
# (build-time is necessarily a snapshot), but bootstrap.sh's runtime existence check against it can.
RUN python3 - <<'PY'
import json
import shutil
import subprocess

T, C, NODE = "/opt/ratifyr/tools", "/opt/ratifyr/codescan", "/usr/local/bin/node"
# name -> argv prefix that runs it (repo_scan._BIN's paths; jscpd and eslint run under node).
TOOLS = {
    **{t: [f"{T}/{t}/bin/{t}"] for t in ("trivy", "syft", "gitleaks", "scc", "osv-scanner")},
    **{t: [f"{C}/venv/bin/{t}"] for t in ("semgrep", "checkov", "bandit", "lizard", "interrogate")},
    "jscpd": [NODE, f"{C}/lint/node_modules/jscpd/run-jscpd.js"],
    "eslint": [NODE, f"{C}/lint/node_modules/eslint/bin/eslint.js"],
    "repomix": [shutil.which("repomix") or "/usr/bin/repomix"],
}
pinned = {}
for path in ("/opt/ratifyr/manifest.json", f"{C}/manifest.json"):
    with open(path) as f:
        pinned.update(json.load(f)["tools"])
manifest, drift = {}, []
for name, argv in TOOLS.items():
    probe = subprocess.run([*argv, "--version"], capture_output=True, text=True, timeout=60)
    first_line = ((probe.stdout or probe.stderr or "").strip().splitlines() or [""])[0].strip()
    manifest[name] = {"path": argv[-1], "version": first_line or None}
    if name in pinned and pinned[name] not in first_line:
        drift.append(f"{name}: images pinned {pinned[name]}, the binary says {first_line!r}")
missing = sorted(set(pinned) - set(TOOLS) - {"grype", "cosign"})
assert not drift and not missing, (drift, missing)
with open("/opt/aidw/tools/manifest.json", "w") as f:
    json.dump(manifest, f, indent=2, sort_keys=True)
    f.write("\n")
print(json.dumps(manifest, indent=2, sort_keys=True))
PY
RUN chown root:root /opt/aidw/tools/manifest.json && chmod 0644 /opt/aidw/tools/manifest.json
# What this image's "latest upstream" section actually installed -- the only record of it, since
# most of it is not pinned. Deliberately NOT in the scanner manifest above: that one flows into
# customer repos' .ai-dev-workflow/manifest.json as their toolchain list. `claude` is the locked
# version the host installs on demand (not in the image; checked at build in the plugin step).
RUN node -e ' \
      const {execFileSync} = require("child_process"); const fs = require("fs"); \
      const version = (cli) => execFileSync(cli, ["--version"]).toString().trim().split("\n")[0]; \
      const lock = JSON.parse(fs.readFileSync("/opt/aidw/tools/tools.lock.json", "utf8")); \
      fs.writeFileSync("/opt/aidw/tools/agent-clis.json", JSON.stringify({ \
        claude: `${lock.claude.version} (on demand)`, copilot: version("copilot"), rtk: version("rtk"), \
        vendor: fs.readFileSync("/opt/ai-dev-workflow-plugins/vendor/resolved.txt", "utf8").trim().split("\n"), \
      }, null, 2) + "\n");' \
    && chown root:root /opt/aidw/tools/agent-clis.json && chmod 0644 /opt/aidw/tools/agent-clis.json \
    && cat /opt/aidw/tools/agent-clis.json \
    && rm -rf /root/.cache/copilot  # `copilot --version` re-unpacked it; no session reads root's (see above)

# Platform-owned semgrep rules (design spec 2026-10-04, Phase 0a): the legacy AIDW_TEST_AUTH seam
# (auth-backdoor.yaml) and, since Phase 2, the no_auth_bypass pack (auth-bypass.yaml), both gating;
# the platform pass attests every rule id in both files (repo_scan.parse_semgrep_platform). Only the
# rule YAML ships -- the `semgrep --test` fixtures beside it stay in the repo. Placed after the
# /opt/aidw chown above, so it stays root-owned and the sandbox user can't edit it. Its path is fixed
# (repo_scan.PLATFORM_RULES_DIR, R148) and outside codescan's general rule packs
# (AIDW_SEMGREP_RULES_DIR), so the general pass runs exactly codescan's rules and the platform pass
# exactly these.
COPY semgrep/aidw-platform/auth-backdoor.yaml /opt/aidw/semgrep-rules/aidw-platform/auth-backdoor.yaml
COPY semgrep/aidw-platform/auth-bypass.yaml /opt/aidw/semgrep-rules/aidw-platform/auth-bypass.yaml
RUN chown -R root:root /opt/aidw/semgrep-rules \
    && chmod 0755 /opt/aidw/semgrep-rules /opt/aidw/semgrep-rules/aidw-platform \
    && chmod 0644 /opt/aidw/semgrep-rules/aidw-platform/auth-backdoor.yaml \
       /opt/aidw/semgrep-rules/aidw-platform/auth-bypass.yaml

# ── /opt/aidw/playwright: platform-owned Playwright wrapper (design spec 2026-10-04 §8) ─────────
# e2e runs the repo's suite through aidw.config.mts whenever the fake IdP is up: it loads the repo's
# own playwright.config.* and adds per-persona projects + the platform's sign-in global setup. No
# package.json here, deliberately -- Playwright would take this directory as the project root.
COPY playwright/ /opt/aidw/playwright/
RUN chown -R root:root /opt/aidw/playwright \
    && chmod 0755 /opt/aidw/playwright \
    && chmod 0644 /opt/aidw/playwright/aidw.config.mts /opt/aidw/playwright/aidw.global-setup.ts \
        /opt/aidw/playwright/aidw.lighthouse.mjs /opt/aidw/playwright/aidw.ui-probe.mjs
# ── Auth Phase 3a: the agent launcher, the tree writer, and the layout they rely on ─────────────
#   - /opt/aidw/bin/run-as-agent: the only sudoers entry (sudoers.d/aidw); see the script's header.
#   - /opt/aidw/bin/tree-write: the platform's race-free write into the agent-shared tree (R5).
#   - /usr/local/bin/aidw-config: the agent's own tool (on every PATH, run as its caller) to declare
#     the config settings its code reads and to export the confirmed ordinary values (spec 2026-10-21).
#   - /etc/gitconfig safe.directory: the tree and its separate git dir are vscode's, and the agent's
#     own git (hooks run `git ls-files`) would otherwise refuse them as "dubious ownership".
#   - /run/aidw: vscode-owned 0755, so only the platform can write the network-rule marker
#     (net.ok, R11) the entrypoint waits for before any repo content runs.
# All of it root-owned and read-only to both users; the explicit modes matter because a build
# context from Windows hands every file over as 0755.
COPY bin/run-as-agent bin/tree-write /opt/aidw/bin/
COPY bin/aidw-config /usr/local/bin/aidw-config
COPY sudoers.d/aidw /etc/sudoers.d/aidw
RUN set -eux; \
    chown root:root /opt/aidw/bin /opt/aidw/bin/run-as-agent /opt/aidw/bin/tree-write /usr/local/bin/aidw-config /etc/sudoers.d/aidw; \
    chmod 0755 /opt/aidw/bin /opt/aidw/bin/run-as-agent /opt/aidw/bin/tree-write /usr/local/bin/aidw-config; \
    chmod 0440 /etc/sudoers.d/aidw; \
    visudo -c; \
    git config --system --add safe.directory /workspace/repo; \
    git config --system --add safe.directory /workspace/repo.git; \
    install -d -o vscode -g vscode -m 0755 /run/aidw

# /opt/aidw itself is root-owned 0755: since Auth Phase 3a nothing at run time creates an entry
# directly in it -- the only writable paths are the agent-owned tools/{mise,python,dotnet} and cache/ made
# above -- so neither user can plant a sibling of, or rename away, a root-owned platform dir
# (semgrep-rules, fakeidp, playwright, bin). It used to be world-writable with the sticky bit,
# which still let the sandbox user create brand-new entries (a node_modules for NODE_PATH to find
# before the real global one, guarded by a pre-made root-owned dir until now). fakeidp and
# semgrep-rules are re-asserted root, with no group/other write. zap is only checked, never
# re-chowned: its RUN made it final, and a recursive chown/chmod here would copy the whole tree
# up into this layer. The check fails the build on any entry not root:root, any group/other-writable
# non-symlink, any unreadable file or any untraversable directory.
RUN chown root:root /opt/aidw && chmod 0755 /opt/aidw \
    && chown -R root:root /opt/aidw/fakeidp && chmod -R go-w /opt/aidw/fakeidp \
    && chown -R root:root /opt/aidw/semgrep-rules && chmod -R go-w /opt/aidw/semgrep-rules \
    && test -d /opt/aidw/zap \
    && test -z "$(find /opt/aidw/zap \( ! -user root -o ! -group root -o \( ! -type l \( -perm /022 -o ! -perm -444 \) \) -o \( -type d ! -perm -111 \) \) -print -quit)"

# Setuid/setgid stripped from every file except sudo (design D12). The container keeps SETUID/
# SETGID among its few capabilities because the platform switches to the agent user through sudo,
# so any other setuid-root binary left here (su, mount, umount, passwd, chsh, chfn, newgrp,
# gpasswd, chage, expiry, the pam password helpers) would be a privilege path nothing uses: there
# is no password login and no mount in a session. The assertion fails the build if the set is ever
# anything but sudo -- e.g. a later apt package that ships its own setuid helper. /usr/bin/sudo is
# an alternatives symlink on Ubuntu 26.04 (to /usr/bin/sudo.ws), so the kept file is its target.
RUN sudo_bin="$(readlink -f /usr/bin/sudo)" \
    && find / -xdev -perm /6000 -type f ! -path "$sudo_bin" -exec chmod u-s,g-s {} + \
    && test "$(find / -xdev -perm /6000 -type f)" = "$sudo_bin"

# On-demand tools (agent/src/sandbox/tools_installer.py): the image holds no Claude CLI and no Core
# Tools, only the links into their read-only mounts, dangling here, under root-owned mountpoints. And
# the agent-owned /opt/aidw/cache (a per-owner volume at run time, which a session can rewrite for
# the next one) holds no executable at all: nothing on any PATH may ever come from it.
RUN set -eux; \
    for link in /usr/local/bin/claude /usr/local/bin/func; do \
        { [ -L "$link" ] && [ ! -e "$link" ]; } || { echo "$link must be a dangling link into the on-demand tools mount" >&2; exit 1; }; \
    done; \
    test -z "$(command -v claude func || true)"; \
    test ! -e /usr/lib/node_modules/@anthropic-ai && test ! -e /usr/lib/node_modules/azure-functions-core-tools; \
    test -z "$(find /opt/aidw/tools-ro ! -user root -print -o -perm /022 -print)"; \
    test -z "$(find /opt/aidw/cache -type f -perm /111 -print -quit)"

# The session user's own home for every docker exec that sets none (see HOME=/root at the top).
ENV HOME=/home/vscode
USER vscode
WORKDIR /workspace

# A per-session tool container: it runs no long-lived service to probe (the agent drives it through
# `docker exec`, and local_docker.py's provision step is the readiness check), so the absence of a
# healthcheck is stated, not forgotten.
HEALTHCHECK NONE

ENTRYPOINT ["/usr/local/bin/ai-dev-workflow-entrypoint.sh"]

# ── /etc/aidw/image.env: the image's ENV as data, for run-as-agent (Auth Phase 3a, R1/R3) ──────
# Every launch builds its environment from scratch (env -i); this file is what it starts from --
# the PATH, the /opt/aidw cache and tool locations, the dotnet/Playwright settings -- and the
# platform's clean exec uses it too, minus PATH. NUL-separated KEY=VALUE records, root-owned, no
# secrets (no ENV in this image holds one).
# A RUN's environment is the image's ENV PLUS every build ARG in scope -- and a stage built FROM
# another inherits that stage's ARGs, so no stage is free of them. They must not reach the agent:
# the runtime never had them before (docker exec gets the image's ENV only), and some are live
# settings to the tools that read their prefix (YARN_VERSION to yarn, MISE_VERSION to mise). So
# every name this Dockerfile declares with ARG is dropped, read from the Dockerfile itself (bind-
# mounted, no layer) so a new ARG can never slip in; the shell's own variables and any build proxy
# go with them. No ARG here shares a name with an ENV -- keep it that way, or that ENV is dropped.
# Named `image`: the notices stage below reads it, and the final stage builds on it.
FROM sandbox AS image
SHELL ["/bin/bash", "-o", "pipefail", "-c"]
USER root
RUN --mount=type=bind,source=Dockerfile,target=/tmp/aidw-Dockerfile \
    args="$(sed -nE 's/^ARG[[:space:]]+([A-Za-z_][A-Za-z0-9_]*).*/\1/p' /tmp/aidw-Dockerfile | sort -u | paste -sd'|')" \
    && test -n "$args" \
    && install -d -m 0755 /etc/aidw \
    && env -0 | grep -zvE "^(HOME|HOSTNAME|PWD|OLDPWD|SHLVL|_|TERM|(HTTPS?|FTP|NO|ALL)_PROXY|(https?|ftp|no|all)_proxy|${args})=" \
       > /etc/aidw/image.env \
    && chmod 0644 /etc/aidw/image.env \
    && grep -qz '^PATH=/opt/aidw/tools/bin:' /etc/aidw/image.env \
    && ! grep -qzE '^(PLAYWRIGHT_VERSION|AIDW_AGENT_UID)=' /etc/aidw/image.env
USER vscode

# The notices for exactly what `image` holds (scripts/image-notices/image-notices.sh). The finished image
# is bind-mounted read-only at /rootfs, never copied into a layer (it is 6+ GB); the sandbox stage brings
# the bash, curl and python3 the scripts need, and the telemetry opt-outs (its layers are shared, and only
# /out leaves this stage). The preamble is the hand-written part (scripts/image-notices/sandbox.md);
# everything else is generated from the image's own SBOM.
FROM sandbox AS notices
USER root
COPY --from=repo LICENSE license-policy.json /repo/
COPY --from=repo .github/syft-image.yaml /repo/.github/
COPY --from=repo scripts/notices.py scripts/sbom_licenses.py scripts/repo_licenses.py /repo/scripts/
COPY --from=repo scripts/security-checks/versions.sh /repo/scripts/security-checks/
COPY --from=repo scripts/image-notices/ /repo/scripts/image-notices/
RUN --mount=type=bind,from=image,target=/rootfs \
    bash /repo/scripts/image-notices/image-notices.sh /rootfs ratifyr-sandbox /repo/scripts/image-notices/sandbox.md /out

FROM image
# ratifyr's LICENSE and the generated notices replace the toolchain base's two files (the base's LICENSE
# is kept inside the notices as ratifyr-images); /licenses/<tool>/ directories stay.
COPY --from=notices /out/ /licenses/
# OCI labels: this image's own, replacing the title and description the toolchain base carries. Here,
# after the notices, so a new tag never invalidates the notices stage's cache.
ARG IMAGE_TAG=dev
ARG IMAGE_SOURCE=https://github.com/ratifyr/ratifyr
LABEL org.opencontainers.image.title="ratifyr-sandbox" \
      org.opencontainers.image.description="ratifyr sandbox: the per-session container the agent's pipeline runs in" \
      org.opencontainers.image.licenses="BUSL-1.1" \
      org.opencontainers.image.vendor="Bancroftway Systems" \
      org.opencontainers.image.source="${IMAGE_SOURCE}" \
      org.opencontainers.image.version="${IMAGE_TAG}"
# The image already runs as vscode (inherited from `image`); stated here so the final stage names its
# own user instead of the notices stage's root, which is the last USER a static reader sees.
USER vscode
