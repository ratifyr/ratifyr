# The sandbox

Every session runs in its own container holding a clone of the target repository. This page
covers its filesystem, who runs what inside it, how toolchains arrive, and what it redistributes.

## The sandbox filesystem

The image is immutable and deliberately small, so a repo needing a toolchain it doesn't ship installs one at runtime — never into the source tree.

| Path | Contents | Lifetime |
|---|---|---|
| `/workspace/repo` | the clone | the session. Never a mount target. |
| `/opt/aidw/tools` | mise-installed SDKs and anything else on `PATH` | the session — an executable on `PATH` is what would carry an attack between two sessions, so it is never shared |
| `/opt/aidw/cache` | npm / NuGet / pip / uv / mise download caches | a named Docker volume per repo **owner** (`aidw-agentcache-<owner>`; the older `aidw-cache-<owner>` volumes belong to a previous uid and are never reused) |
| `/workspace/repo/agent-work/codebase-map.md` | a compressed codebase map -- repomix signatures, bodies elided (`agent/src/codebase_map.py`) -- generated once per stage per run for the stages in `AIDW_CODEBASE_MAP_STAGES` (default plan, minimal-code-to-green, remediation); their draft prompt points at it rather than inlining it (a retry resends the whole prompt; Copilot caps a prompt argument at 128 KiB). Over `AIDW_CODEBASE_MAP_MAX_CHARS` it becomes a plain file list; any failure just drafts without it | the stage (gitignored, like all of `agent-work/`) |

Both `/opt/aidw` paths are created and declared in the image itself, so a container behaves identically with or without the volume attached — the mount is an accelerator, never a correctness dependency. On Azure ACI (provider disabled since 2026-10-17) the cache was an Azure Files share and is **off unless `AIDW_CACHE_SHARE` is set**: SMB's many-small-file throughput is poor enough that the cache can be slower than re-downloading, so it gets enabled after measurement.

[agent/sandbox-image/bootstrap.sh](../agent/sandbox-image/bootstrap.sh) runs after the clone and after the git credentials are destroyed. It installs only what the repo declares for itself (`.tool-versions`, `mise.toml`, `.nvmrc`, `.node-version`, `package.json` `engines`, `.python-version`, `requires-python`, `global.json`), Node only from mise's own registry — a config naming an arbitrary plugin git URL is refused, since that is third-party shell that would otherwise run automatically before anything else in the container. Failure is never fatal: a missing toolchain surfaces later as a real build error, which beats a container that refuses to start. `apt-get` at runtime is impossible by construction (neither sandbox user is root); a genuine OS-package need is a `BASE_IMAGE` change.

What it found is recorded three ways: `.ai-dev-workflow/manifest.json`'s `toolchain` key (durable per repo, rewritten only when the tool set actually changes, and used for a warm start next run), `.ai-dev-workflow/ledger.jsonl` (this run's install metrics), and a host-side `agent/agent-work/toolchain.jsonl` (`$AIDW_TOOLCHAIN_LOG`). The host-side log is the one that answers "what should the next image ship" — commits are pushed to the single `ai-dev-workflow` work branch at every stage end, so the in-repo copy survives the container.

### Who runs what in the sandbox

Two users share a sandbox. The platform (git, the fake IdP, every check that decides a verdict) runs as `vscode`; the running-app checks run beside the sandbox in the app scan container (below). Everything that executes repo content (the agent CLIs, installs, builds, tests, Playwright, the app, the quick checks) runs as a separate `agent` user (uid 2001), reached only through one root-owned launcher, `/opt/aidw/bin/run-as-agent <run|verify|app|cli>`, the single sudoers entry. Every exec declares its side with `exec_in_sandbox(..., runs_as=...)`; the old `trusted` flag is gone. Platform execs get a clean environment, a root-only `PATH` and a pinned git dir (`/workspace/repo.git`, readable by `agent`, writable only by the platform), and only the platform commits. Secrets live in `/home/vscode` (0700), which `agent` can't enter: the app's env file is injected by the launcher's `app` mode and only that mode carries it, and the CLI credentials reach `agent` only in `cli` mode. The full scan runs in a separate scan box (below). On local Docker the host also applies an iptables rule that rejects the private ranges, the metadata address and non-loopback IPv6 (DNS stays open), so repo code can't reach the agent server; ACI is disabled, so no sandbox runs there. After a turn and before every measurement, the platform kills every `agent` process. The mechanism and its known limitations are in [agent/sandbox-image/README.md](../agent/sandbox-image/README.md).

## Third-party components and redistribution

The sandbox image ships to SaaS deployments **and** on-prem customers, so everything baked into it
is redistributed. Ground rule: scan/build tools run **unmodified as subprocesses** inside the
container — mere aggregation — so copyleft components are fine to ship *with their compliance
obligations met* (licence text in the image, notices kept, pinned upstream source recorded); the
base image already redistributes `git` (GPL-2.0) and coreutils (GPL-3.0) the same way. What actually
excludes a component: **no redistribution grant**, or terms forbidding **"as a service"** use.

The full inventory — every tool, SPDX id, version pin, licence-file location and the
vulnerability-database attribution list — lives in
the image's generated `/licenses/THIRD-PARTY-NOTICES.md`, whose hand-written preamble is
[scripts/image-notices/sandbox.md](../scripts/image-notices/sandbox.md); the
licence texts are at `/licenses/<tool>/`. The image ships no scanner, vulnerability database or
semgrep rule pack: they are ratifyr/images' codescan image, which the host pulls and runs as the
scan box (below) and which carries its own notices and licences. Nor does it ship ZAP, its Java
runtime or Lighthouse: they are ratifyr/images' appscan image (the app scan container, below). The judgment calls:

- **Official semgrep rules are gone.** The Semgrep Rules License v1.0 permits use "only for your own
  internal business purposes" and forbids distributing the rules or making them "available to others
  as a service" — both of which this product does. The scan image vendors MIT-licensed community packs
  instead (SHA-pinned and licence-asserted by codescan's build, ratifyr/images `tools.lock.json`
  `rule_packs`); the
  LGPL-2.1 semgrep *engine* stays, recorded as `permissive: false` in every scan report. Language
  SAST is carried by bandit (Python, Apache-2.0), the `eslint-security` adapter (JS/TS) and Roslyn's
  Security category (.NET).
- **GitHub Copilot CLI** ships under its licence's §2 redistribution grant: unmodified, as part of an
  application providing material functionality beyond it, never standalone, licence + notices
  included (`/licenses/copilot-cli/LICENSE.md`), this application licensed independently.
- **Claude Code CLI has no redistribution grant** ("© Anthropic PBC. All rights reserved. Use is
  subject to Anthropic's Commercial Terms of Service."). The image does not carry it: the host
  installs it on first use from Anthropic's own distribution, under the operator's acceptance of its
  terms, into a read-only volume the sandbox mounts (see On-demand installs below). The Claude
  *Agent SDK* is not a workaround: its MIT licence covers the wrapper only, and it bundles this same
  CLI under these same terms.
- **SonarAnalyzer.CSharp** (Sonar Source-Available License 1.0, "no competing use") is referenced by
  the .NET template and restored from NuGet by customer builds, not shipped in the image. Kept by
  decision (2026-08-29), recorded in the notices file.
- GPL-3.0 tools evaluated for the scanner (hadolint, shellcheck, ansible-lint) are **legally fine to
  ship with notices** — deferred on value, not licence. grype/pmd/scancode/radon stay out as
  redundant.

## Supported toolchains

The sandbox image is built `FROM` ratifyr/images' `toolchain` image, pinned by digest: .NET 11 and
10, Node.js 26 and 24, Python 3.15 and 3.14 (each the newest patch at least seven days old, checked
against the lock in ratifyr/images), plus uv, mise, gh, git and build-essential.

> The toolchain image carries the two newest GA majors of each runtime — .NET, Node.js and Python —
> and defaults to the newest. A new major is added on its GA day (never a preview or RC); the major
> two back leaves the image in the same change and stays available on demand. A repository selects
> its runtime with the file its ecosystem already uses (`global.json`; `.nvmrc`, `.node-version`,
> `.tool-versions`, `mise.toml` or `package.json` `engines`; `.python-version` or `requires-python`).
> A version that is not in the image but still supported by its vendor is installed at session start
> from the vendor and cached on the host. Frameworks and their CLIs (Angular, Next.js, Vite, Nuxt,
> Astro, Expo, TypeScript, Prettier …) are not part of the image: they are the project's own npm
> dependencies at the version its lockfile says, and scaffolding runs `npx -p <package>@latest`.

One exception today: the sandbox still installs TypeScript, Prettier, ESLint and the Angular CLI
globally (in `/usr/lib/node_modules`) for repositories without a `package.json`; they leave with the
lean sweep.

The mechanism, per runtime (`bootstrap.sh` runs it as the agent after the clone):

- **.NET**: both SDKs side by side in `/opt/dotnet`, root-owned. `global.json` picks one; without it
  the highest wins. A pin to an SDK that is not baked is installed with `dotnet-install.sh` into the
  session's `/opt/aidw/tools/dotnet`, which comes first on `PATH`. `dotnet-ef` follows the newest SDK.
- **Node.js**: both majors are mise *system* installs, root-owned and read-only, with mise's shims on
  `PATH`; `/usr/local/bin/node` is always the newest, for the platform's own scripts. `.nvmrc`,
  `.node-version`, `.tool-versions` or `mise.toml` selects one; without those, the newest baked
  version that satisfies `engines.node` (npm's own semver), or else the lowest major it allows, is
  written into the agent's global mise config (never the repository). Any other version goes into the
  session's `/opt/aidw/tools/mise` and dies with it. Global npm packages live in `/usr/lib/node_modules`
  (prefix `/usr`), outside either Node.
- **Python**: uv-managed CPythons at `/usr/local/bin/python3.<minor>` (`python` is the newest);
  `python3` stays Ubuntu's 3.14, which the platform's scripts and the Python scanners use. A
  `.python-version` or `requires-python` that no baked interpreter satisfies is installed by
  `uv python install` into the session's `/opt/aidw/tools/python`, with `python3.<minor>` on `PATH`.
  There is no system `pip`: use a virtual environment (`python -m venv`) or uv.

Each pin to a baked version resolves offline; `agent/sandbox-image/test/bootstrap.test.sh` proves
that with `--network none`, plus the on-demand and unsupported cases. Every choice lands in
`agent-work/toolchain-bootstrap.json`.

Why two majors and not every supported version: an extra .NET SDK is about 700 MB and a Node major
about 100 MB, against an 8 GB sandbox budget. Why not one: a brownfield repository on the previous
LTS is the common case.

## On-demand installs

Two tools are not in the image: the Claude Code CLI, whose terms do not allow redistribution, and
Azure Functions Core Tools, about 0.8 GB that few repositories need. Both are pinned in
[agent/src/sandbox/tools.lock.json](../agent/src/sandbox/tools.lock.json): a version and a sha256
for each architecture, plus the sha512 of the CLI's npm package. Bumps are automated: Renovate moves a
version after a 7-day cool-off, CI's `tools-lock` job runs `scripts/tools-lock-refresh.py --rehash`,
which re-downloads every artifact and checks each hash against the vendor's published value (npm
`dist.integrity`, Anthropic's per-version manifest, Copilot's `SHA256SUMS.txt`, Core Tools' `.sha2`),
and `renovate-notices.yml` commits the hashes to the PR. Claude Code patch and minor updates (npm
registry signatures) and Copilot CLI patch and minor updates (no signature; the owner accepted the
checksum checks alone on 2026-12-10) merge on green checks; Core Tools publish no signature, so their
PRs, a new major and a changed Copilot `LICENSE.md` wait for a person.

- **When.** A Claude session waits for the CLI before its container starts. Core Tools is installed
  when a freshly provisioned session's clone holds a `host.json`, the Azure Functions project
  marker. A Copilot session installs nothing.
- **How.** The agent host runs a short-lived helper container from the sandbox image, as root with no
  capabilities, under the sandbox's seccomp profile and network rule (no private addresses). It
  downloads from the vendor's own distribution, checks every file against the lock, and installs
  into the Docker volume `aidw-tools-<tool>-<version>`. The CLI's npm postinstall never runs: the
  native binary is fetched separately against the sha256 from Anthropic's per-version manifest.
- **Once per host.** The helper holds a file lock inside the volume, so concurrent sessions install
  a version once, and the install becomes visible only after every check passed. Volumes for
  versions the lock no longer names are removed at a later check, once no session mounts them.
- **Read-only.** Every session mounts the volumes read-only at `/opt/aidw/tools-ro/<tool>`. The
  image holds only the links `/usr/local/bin/claude` and `/usr/local/bin/func`, which resolve into
  those mounts, so no session can change what the next one runs. The agent-owned cache volume
  `/opt/aidw/cache` never holds an executable, and the image build asserts it.

The first Claude session on a host costs one download of about 400 MB; later sessions start as
before. The build still checks the locked CLI's flags and validates every plugin with it, from a
build cache that never becomes an image layer.

## The scan box

The full check (every tool in `repo_scan.BOX_TOOLS`: scc, lizard, jscpd, gitleaks, trivy, osv-scanner,
semgrep and the platform pack, checkov, interrogate, bandit, eslint-security, syft and the nosem
listing) runs outside the sandbox, in a short-lived container started from ratifyr/images' codescan
image, pinned by digest (`AIDW_SCAN_IMAGE` overrides it; Renovate moves it with
`.github/codescan.digest`). Moving that digest updates the scanners without rebuilding the sandbox.
The quick checks that run while code is written (the Stop hooks' bandit and eslint-security, ruff,
prettier, the design checks) and the tools that need the workspace's toolchain, its `.git` or a build
(git churn, the contrast and design checks, the .NET doc build, the outdated-dependency probe, the
Eval layer, coverage) stay in the sandbox. The sign-in bypass check's semgrep runs in a box too.

- **The quick checks' tools.** The sandbox has no route to Docker, so its bandit and eslint-security
  come from the scan image another way: the host copies codescan's bandit environment and lint tree,
  once per scan image, into a root-owned volume (`aidw-quicktools-<image id>`) that every sandbox
  mounts read-only at `/opt/ratifyr/codescan`. The sandbox image itself ships no scanner, and moving
  the scan image's digest moves the quick checks too. bandit runs on the sandbox's own Python, so the
  scan image and the sandbox stay on one Ubuntu release (ratifyr/images builds both on it). A session
  does not start when the scan image is not on the host and cannot be pulled.

- **What it gets.** A read-only copy of the files: for Code Health, the commit's extraction (and its
  unfiltered twin for the platform pack), copied while the agent sweep's claim is held; for a
  live-tree scan, the files the next commit would hold (`git ls-files -co --exclude-standard`, listed
  by the agent). Gitignored files (`.env`, `node_modules/`, `bin/`, `obj/`) never leave the sandbox.
  The copy is one tar written inside the sandbox, streamed out with `docker cp` (which never follows
  a link) into a fresh volume. The platform rule pack is the scan image's own, read at a fixed path,
  so its rule ids stay `opt.aidw.semgrep-rules.aidw-platform.*`.
- **How it is isolated.** No network, a read-only root filesystem, every capability dropped,
  `no-new-privileges`, the sandbox's seccomp profile and codescan's own uid 10001. No credentials,
  no environment secrets, no Docker socket. The copy is mounted read-only; scanners write only to a
  tmpfs. One box per scan, removed with its volume when the scan ends; a box an agent crash leaves
  behind stops itself (it is `sleep`, run with `--rm`), and its volume is removed a day later.
- **Never blocking.** A box that cannot start fails its tools (each reads "failed" with the reason),
  like any tool that cannot run; the scan's other tools still report.

## The app scan container

The checks that need the running app (the signed-out route probe, the production route check,
Lighthouse, the responsive and brand UI probe, and ZAP) run outside the sandbox too, in one
short-lived container per app boot, started from ratifyr/images' appscan image, pinned by digest
(`AIDW_APP_SCAN_IMAGE` overrides it; Renovate moves it with `.github/appscan.digest`). The host
pulls it when a session starts.

- **What it gets.** One input document on stdin (`app_scan.build_input`): the targets, the checks to
  run, the routes and the access rules they are judged by, the test users' saved sessions, the fake
  identity provider's CA, and the settings appscan reads. Nothing else: no volume, no file, no
  credential in its environment. Its JSON result comes back on stdout, masked with every value the
  document carried before anything stores it.
- **How it is isolated.** It joins only the sandbox's network namespace, so it reaches the app on
  `localhost` and sees no other network. Every capability dropped, `no-new-privileges`, a read-only
  root filesystem, a tmpfs `/tmp`, memory, CPU and process limits, uid 10001 and Docker's default
  seccomp profile. It is removed when the scan ends, after a failed attempt, and when a session
  stops (label `org.ratifyr.app-scan`).
- **Never blocking.** A scan that cannot start, or a result that cannot be read, leaves only the
  checks that needed it "not measured": no fix lap and no red gate; the Metrics Report says so.

## Scan data refresh

The scan image bakes the vulnerability databases (trivy, OSV) and the semgrep rule packs of its
build day, and every scan runs offline. A scan image pinned for weeks still scans with recent
advisory data:

- **When.** Before a session's container starts, the agent host checks the Docker volume
  `aidw-scandata-<key>`, where the key is the scan image's id, so every box from the same image
  shares one volume. If its data is older than `AIDW_SCAN_DATA_REFRESH_MAX_AGE_HOURS` (default 24) or
  absent, it refreshes it. `0` never refreshes, for hosts with no internet access; the boxes then
  scan with the image's own databases.
- **How.** The same short-lived helper container as the on-demand installs, run from the scan image
  (its trivy and osv-scanner) with a read-only root filesystem, and the network rule a session gets,
  applied from the sandbox image: `trivy image --download-db-only` and osv-scanner's offline
  databases for npm, NuGet and PyPI, checked the way the image build checks them, then swapped in by
  renaming a `current` link. A file lock in the volume makes concurrent session starts download
  once. The two newest downloads are kept, because another box may still be scanning with the older
  one. Volumes for other keys are removed after a successful refresh, once no container uses them.
- **Read-only.** Every scan box mounts the volume read-only at `/opt/aidw/scandata`. trivy and
  osv-scanner read `/opt/aidw/scandata/current` when present and the image's copy otherwise. Nothing
  a session runs can write the data the platform scans with.
- **Never blocking.** An offline host or a failed download leaves the boxes on the data they have,
  with a warning in the agent log. If no trivy database is available at all, the scan reports trivy
  as degraded with that reason; it never scans without one.
- **Disclosed.** Each scan records trivy's database date. The Metrics Report's Code Health context
  states it ("Vulnerability data: as of <date>"), and when it is older than
  `AIDW_SCAN_DATA_MAX_AGE_DAYS` (default 14) the Quality tab shows "vulnerability data is N days old"
  and the report adds the age.

The sandbox carries no grype; grype's database is the images repo's scanbase concern.

## Hardening

The image strips the setuid and setgid bits from every binary except sudo (`/usr/bin/sudo`, an
alternatives link to `/usr/bin/sudo.ws` on Ubuntu 26.04), and its build asserts that. A session container runs with every Linux capability dropped except the four it was
measured to need (`CHOWN`, `SETUID`, `SETGID`, `SETPCAP`) and `AUDIT_WRITE`, which lets `sudo` write
its audit record instead of printing an error into every agent command's output; only the network
helper also gets `NET_ADMIN`. The agent process itself holds no capability. It runs under a seccomp profile, [agent/src/sandbox/seccomp.json](../agent/src/sandbox/seccomp.json):
Docker's default profile minus `ptrace`, `mount`, `keyctl`, `bpf` and `unshare`.

The agent refuses a sandbox image from a registry unless it is pinned by `@sha256` digest. A local
image name with no registry is never pulled, so a look-alike name on Docker Hub cannot be pulled in
its place. `AIDW_SANDBOX_IMAGE` selects the image.
