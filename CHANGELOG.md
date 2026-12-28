# Changelog

All notable changes to ratifyr are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow
[docs/RELEASE-POLICY.md](docs/RELEASE-POLICY.md).

## [Unreleased]

### Added

- **The start file**: the end-to-end stage boots the app from `appscan.json` at the repository root, the
  checked file every process's build, start, port and readiness come from (appscan's schema). A
  repository without one gets a draft from what discovery finds (the development commands, the
  production recipes, the API address and `WEB_ORIGIN` wiring), written to the repository once every
  process answered. A start file that breaks a rule fails the run's "app startup" check with every
  problem named. Each process waits for readiness at its declared path and status (any HTTP answer when
  none is declared), and the production boot runs each process's production build and start with the
  production switches set last (`NODE_ENV=production` included), so no file can boot the scan target as
  Development. A file may not set a name only the platform sets (boot mode, trust store, sign-in
  identity, harness switches), and supplies only the names it wires with a placeholder: a literal or
  empty value still holds the run for a person. A start file no person wrote (the agent's, a draft, an
  earlier run's) must match its stack's sample, or run every process in a discovered app's folder as
  the tier discovery found and build, start (in both profiles) and take its port there exactly as the
  platform drafts it, with only placeholder wiring in its env, a process for every app the platform
  knows how to ship, and a UI process scanned first; processes a person committed (in the latest
  commit of the file the platform did not make) are used as written. A drafted process always runs
  in its app's folder. No agent turn (a draft, a fix, the README writer) may change `.github/workflows`,
  and those turns restore it as the last commit holds it on every path; only the build stage (its draft
  and its fix) and an end-to-end fix after a platform-detected boot failure may change the start file.
  API-only apps are booted and scanned like any other (the signed-out route check, the production
  routes and ZAP, no screenshots or page checks); end-to-end skips one only when nothing starts. Before
  the final measurement the run writes the approved plan's routes and the signed-out allowlist into the
  start file, and the repository's CI workflow, `.github/workflows/ratifyr.yml`, from its stack's
  sample (the default branch, ratifyr's own scanner pins, and a repository secret for each startup
  setting a person set in ratifyr; any other is named in the file for a person to add), in one commit.
  The sign-in settings the platform's test identity provider gave the run's boot (and `AUTH_SECRET`) go
  into the start file's `config` as startup settings that take a placeholder, so CI, which has no such
  provider, still starts the app; one the agent already listed as a startup setting takes the
  placeholder too, rather than being named in the workflow for a person to add.
  A workflow without ratifyr's marker line is a person's and is left as written. A repository built on
  no stack sample gets the stacks' code-only workflow (`github/ratifyr-code.yml`: codescan and its badges,
  no app scan, since how it installs its dependencies is unknown), and its README lists only the code
  badges. The platform's broad commits never take a change under `.github/workflows`, and
  self-hosted GitHub Apps now need **Workflows: Read and write** ([SELF_HOSTING.md](SELF_HOSTING.md)). The
  Metrics Report, and so the pull request, shows how the start file differs from its stack's sample and
  whether the run changed it. The app scan's per-framework filters still come from discovery, never
  from the file. The stack
  templates move to ratifyr/stacks v1.4.4, whose stacks all carry a proven sample
  (`samples/<id>/appscan.json` and `ci.yml`); the agent refuses a templates checkout where a stack has
  one sample file without the other. In the angular-dotnet and blazor-dotnet samples the API serves the
  built web app in production (`prod_via`): the production boot starts only the API and scans the web
  app as the primary UI on the API's port. The Next.js stacks send a failed sign-in to `/signin/error`,
  which never starts another sign-in (the old `/signin` error page looped when no identity provider
  answered), and the angular-dotnet development proxy no longer turns off certificate checks. The
  angular-dotnet unit tests run on the Angular CLI's own Vitest (`ng test`), with the coverage tool saved
  as a dev dependency.
- **The scan box**: the full check (Code Health and every live-tree scan) runs in a short-lived
  container of its own, started from the pinned ratifyr/images codescan image, with a read-only copy
  of the code, no network and no credentials. Moving the scan image's digest (`AIDW_SCAN_IMAGE`)
  updates the scanners without rebuilding the sandbox, and Code Health no longer holds agent work
  while it scans. Live-tree scans now see only the files the next commit would hold, so a secret in
  a gitignored `.env` is no longer reported. Hosts pull the scan image (about 0.8 GB to download, 4.8 GB on disk) when a session
  starts ([docs/SANDBOX.md](docs/SANDBOX.md)). The sandbox image ships no scanner: the quick checks
  while code is written run the scan image's own bandit and eslint-security toolchain, which the host
  mounts read-only into every sandbox.
- **My settings → Your Claude subscription**: each person can save their own Claude subscription
  token (from `claude setup-token`) and run Claude sessions on their own Claude plan instead of the
  organization's Anthropic API key. A session always runs on the token of the signed-in person who
  opened it or acted on it last; the token is stored encrypted and never becomes an organization
  credential. Needs the sandbox image built from this release.
- **Settings → Advanced → Sign-in and admins**: who may sign in (GitHub organizations, people), more
  admins and an organization whose owners are admins, changed while the app runs and applied within a
  minute. A saved value wins over the frontend's `.env`; admins listed in `.env` always stay admins.
  `.env` now needs only six values to start ([docs/CONFIG.md](docs/CONFIG.md)).
- **codescan badges in generated repositories**: when ratifyr writes a repository's README, it puts
  the codescan badges (status, Code Health and its four rows, each marked self-reported, with the
  Bancroftway mark) under the title. At the end of each run it commits the measured badges to the
  repository's `badges` branch, in a folder for that run's work branch, so a branch that is never
  merged does not change the badges `main` shows. GitHub shows them in private repositories too.
  A README written by a person gets no badges and no `badges` branch.
  The README also shows the six appscan badges (appscan, app scan, DAST, accessibility, performance,
  route security) that the repository's workflow writes beside them on every push to `main`.
- **The app scan container**: the checks that need the running app (the signed-out route probe, the
  production route check, Lighthouse, the responsive and brand UI probe, and ZAP) run in one
  short-lived container per app boot, started from the pinned ratifyr/images appscan image
  (`AIDW_APP_SCAN_IMAGE`, `.github/appscan.digest`). It shares only the sandbox's network namespace,
  gets its input on stdin and nothing else, and is removed after every scan and when a session stops
  ([docs/SANDBOX.md](docs/SANDBOX.md)). New settings: `AIDW_APP_SCAN_MEMORY_MB`, `AIDW_APP_SCAN_CPUS`,
  `AIDW_APP_SCAN_PIDS_LIMIT`, `AIDW_APP_SCAN_DEADLINE_SECONDS`. Hosts pull the appscan image when a
  session starts.
- **ratifyr scans itself running**: `appscan.json` at the repository root says how to boot ratifyr
  (the agent against Postgres, then the web app's production build), and a CI job, `appscan-self`,
  boots it on the runner with a throwaway database and throwaway secrets and scans it signed out with
  the pinned appscan Action (route checks, ZAP, Lighthouse and the UI probe). It runs on pushes to
  `main`, nightly and on demand, and is not a required check. Its six badges (appscan, app scan, DAST,
  accessibility, performance, route security) go to the `badges` branch and show in the README.

### Fixed

- A Python project's type check sees its own packages. The sandbox image's `mypy` runs on the image's
  interpreter, which has none of the project's packages (they live in its `.venv`), so a build check that
  ran a bare `mypy .` read every import of them as `Any`, and a strict config failed on errors no code
  change could clear. The image's `mypy` now checks against the active virtualenv, else the working
  folder's `.venv`; an explicit `--python-executable` or `--no-site-packages` is left as given.
- A fix that scaffolds an app keeps the app's own `.gitignore`. The fix guardrails reverted any new ignore
  line for a build-style folder below the repository root (`ng new`'s `/dist`, `/coverage`), reading it as
  code hidden from Code Health. Such a line is now reverted only when it matches a file git tracks.
- Two Python apps imported from one folder (sibling packages) are two apps: the start file drafts a
  process for each and its check names a missing one, where the second was dropped without a word. A
  port stated in a package's folder attaches to its app again.
- A fix that moves a page can take its tests along. The fix guardrails restored every renamed test
  file, so a page moved to a new folder left its tests behind importing a file that was gone, and the
  production build failed every lap after. A test that moves with the code it imports (a relative
  import resolves from its new folder and not its old one) is now kept; any other rename is still
  restored, and lost test cases are still reverted.
- A sign-in failure page no longer brings back the redirect loop it was built to end. The
  authentication requirement now names the exact auth plumbing paths the sign-in checks accept, and
  puts a page the sign-in flow must show signed out at one of them (a sign-in failure page at
  `/signin/error`). Before, a plan could place it at a new path it took to be plumbing, the end-to-end
  auth check failed that path, and the fixer closed the page and rewrote its criterion's tests to expect
  sign-in. The fix guardrails now say to move such a page to a fitting plumbing path and keep its tests,
  and never to invert an approved criterion's tests.
- Fewer redone code laps over a new screen built bare. The code stage's instructions now say that a
  wireframe's containers and control kinds are not cosmetic: a card it draws is a container on the page,
  and a link drawn as a button is styled as one with the app's own classes and touch-target size; only
  wording and colours may differ.
- A coverage command that worked once no longer fails on every later run of the same repository.
  The coverage step could install a missing coverage tool without recording it (`npm install
  --no-save`), so the command it saved passed only in that run's container; a fresh clone failed with
  "Code coverage requires @vitest/coverage-v8". It now adds such a tool to the project's own
  dependency files at the version matching the test runner.
- Fewer end-to-end fix laps over a test that finds a list row by its text and then edits it. The
  tests stage's instructions now say that a text filter reads rendered text only and finds its element
  again on every use, so once the row becomes an edit form (its text moves into an input's value) the
  filter matches nothing; such a test narrows by the row's position or a test id still rendered.
- Fewer redone plan laps when a ticket's Specification reads differently from behaviour an earlier
  ticket delivered. The plan audit sent the plan back for a product decision no redraft could make
  (re-planning delivered work is refused, and the Specification is already approved), so every lap
  failed the same way. Delivered behaviour now stands unless the ticket rewords its criterion: the
  drafter and the audit make the ticket's new steps match it, and the gate's message says that work a
  ticket's own criteria need goes in a step that cites them.
- Fewer redone code laps over tests the code stage adds. Its instructions now say that a test it adds
  asserts what its name and its criterion claim, and anchors on something present before any absence
  check; its own audit already held it to that. The absence-first check also reads `toHaveLength(0)`,
  `toHaveBeenCalledTimes(0)` and `toHaveReturnedTimes(0)` as absence, and the Testing Library matchers
  (`toBeInTheDocument()`, `toHaveTextContent(...)`, `toBeDisabled()` and the like) as a presence anchor,
  so a test anchored with them is no longer flagged. When a turn ends with a test finding the tests
  or coverage gate rejects still in place (a kept near-duplicate, a criterion still short of unit
  tests), the same-turn hook now blocks once more instead of letting a lap be spent on it. Both need
  the sandbox image built from this release.
- A repository's config values and a person's own Claude subscription token reach the sandbox again.
  The agent launcher runs as root without the capabilities to look inside the platform user's private
  home, so it treated `app.env`, `config.env` and `cli.env` as absent: apps booted and tests ran
  without the repository's values, and a session on a personal token failed with "Not logged in"
  (or quietly used the organization's key). The launcher now opens these files as their owner. Needs
  the sandbox image built from this release.
- People who are not admins can start sessions again: the settings banner read the admin-only
  organization settings, so it always reported "no usable coding-agent credential" to everyone else
  and kept the New Ticket form disabled.
- Self-hosting with Docker Compose: the web app, the agent, SQL Server Express and a one-shot
  migration service, with `scripts/selfhost-init.sh` and [SELF_HOSTING.md](SELF_HOSTING.md). The
  frontend binds to loopback and refuses a plain-http public `AUTH_URL`.
- The agent boots without a ready database: `/healthz` answers at once and other routes return 503
  until the database connects.
- SQL login connection mode beside Azure SQL tokens and local trusted connections.
- Per-repository scan policy: admin-declared rule scopes the Code Health score does not count,
  listed with counts and reasons in every Metrics Report and the Quality tab. A scope never hides a
  secret or a critical finding.
- Test harness: pytest runs every agent module's `_demo()` self-check; vitest, `node:test` and a
  Playwright smoke cover the web app; coverage goes to Codecov.
- Guards: every shipped tool opted out of vendor telemetry (`telemetry-optouts.env`, checked in CI),
  a license policy over the production SBOM, generated third-party notices, and a public-tree check
  for private values.
- Setting `AIDW_SEMGREP_RULE_TIMEOUT_SECONDS`.
- Provenance record: every run appends signed lines to `.ai-dev-workflow/provenance.jsonl` in the
  repository, anchored in `AGENTS.md`, a commit trailer and the Metrics Report. It holds no email,
  user id, licensee name or prompt text, and is never sent anywhere.
  `python -m src.provenance verify <repo>` checks it.
- License token: an offline-verified Ed25519 token in `AIDW_LICENSE_ID`. A build released on or
  before the token's `expires` date stays licensed. There is no online check.
- Evaluation mode: without a valid license, every page shows a banner, and the pull request, the
  report footer and the provenance record state it.
- Declared free use: `AIDW_LICENSE_FREE_USE` (`personal`, `non-profit` or `open-source`, an Org
  Setting) records the free use LICENSE grants a deployment without a token. It replaces the
  evaluation banner, the footer and reports name it, and provenance records `free:<basis>`, so the
  record tells free production use apart from evaluation. A valid license token always wins.
- Seat use: Org Settings shows the seats used this month against the licensed seats, and admins
  can export the monthly history. Going over is a warning, never a block.
- Claude Code CLI and Azure Functions Core Tools are installed on demand: the host downloads each
  once, checks it against `agent/src/sandbox/tools.lock.json`, and mounts it read-only into
  sessions. A weekly workflow proposes version bumps and refuses one whose hash or signature fails.
- Vulnerability data refreshes at session start into a read-only volume
  (`AIDW_SCAN_DATA_REFRESH_MAX_AGE_HOURS`, 0 = never); the Quality tab warns when it is older than
  `AIDW_SCAN_DATA_MAX_AGE_DAYS`, and the Metrics Report states its date. An offline host unpacks
  the copy built into the image.
- The sandbox bakes two majors of each runtime (.NET 11 and 10, Node 26 and 24, Python 3.15 and
  3.14); `bootstrap.sh` follows a repository's `global.json`, `.nvmrc`/`.node-version`,
  `package.json` `engines`, `.python-version` and `requires-python`, installing others on demand.
- Stacks come from the MIT `ratifyr/stacks` repository (`AIDW_TEMPLATES_DIR`); a stack may name
  the runtimes it needs.
- Every image carries `/licenses/LICENSE` and a notices file generated from its own contents, and
  every release publishes the corresponding source of its copyleft components.

### Changed

- **One scan core, one scorer**: the scanner parsers, gating, scan-policy validation, the Code Health
  score and the Code Health part of the Metrics Report now come from ratifyr/images' codescan package
  (MIT), which ratifyr imports at exactly the code inside its pinned codescan image (a CI check). codescan's own
  score and report (its CLI, GitHub Action and MCP server) are therefore exactly ratifyr's Code Health.
  The report page every scanner shares (gauges, brand, badges, SARIF, redaction, report text and the
  generic scoring) is ratifyr/images' ratifyr-report package, pinned at the same commit and checked the
  same way.
- **Metrics Report page**: the Report tab and downloaded reports carry the Bancroftway lockup and the
  product footer, light only, like the rest of the app.
- **The full check runs the codescan CLI**: the scan box runs one `codescan scan --profile ratifyr`
  instead of ratifyr's own tool runner. Finding keys, rule ids, Code Health scores and gating are
  unchanged (compared on a .NET, a Next.js and a Python repository). It scans exactly the files ratifyr
  hands it, as before: a committed file that a `.gitignore` matches is still scanned. One difference:
  secrets are searched in every committed file, vendored and build folders included (`vendor/`,
  `dist/`, a committed `node_modules/`), and a secret there gates the run; vulnerability and code
  findings in those folders still do not.
- **Running-app checks**: the end-to-end stage's records, gates and fix laps are unchanged, with these
  differences. A scan that cannot run, or an input it cannot read, leaves only the checks that
  needed it "not measured" (no failed test, no fix lap, no red gate). GET rules the plan gives the
  UI tier are now loaded by Lighthouse and the UI probe too, and a rule that makes a route anonymous
  extends the signed-out probe's anonymous list. A signed-out probe with more routes than
  `AUTH_GATE_MAX_PROBES` reports "incomplete" (not measured) instead of passing on the routes it
  reached. `E2E_LIGHTHOUSE_TIMEOUT_SECONDS` must be 1 or more. Credentials are masked in the scan's
  text, never in the fields the gates read (a session cookie whose value is `High` no longer hides
  every High ZAP alert's risk); a gate field holding a value outside its vocabulary fails that check
  (not measured).
- **The end-to-end stage boots only from the start file**: it no longer works out how to start an app
  by itself. A repository without `appscan.json` gets a draft from what discovery finds; when there is
  nothing to draft one from, the run fails its "app startup" check and says so. The turn each lap that
  used to start the app now only reads the routing source and lists the pages and API endpoints the
  checks visit, and later laps of the same attempt reuse that list (`AIDW_E2E_REUSE_PROVEN_LAUNCH`). The
  boot's own recipe table (a draft carries the production commands instead) and the reuse of a start
  command an earlier stage or lap proved are gone.

- License: ratifyr is now under the Business Source License 1.1 (`BUSL-1.1`), not MIT. Evaluation
  and non-production use are free for anyone; individuals, non-profit organizations, government
  institutions and OSI-licensed public projects also get free production use; a for-profit needs a
  commercial license once generated code or reports go into production. Each version becomes
  available under the Apache License 2.0 four years after it is first publicly distributed. The
  evaluation banner now says who needs a license instead of forbidding deployment. New: [NOTICE](NOTICE),
  [COMMERCIAL-LICENSE.md](COMMERCIAL-LICENSE.md), [TRADEMARKS.md](TRADEMARKS.md), and the
  individual and entity contributor license agreements in [docs/legal/](docs/legal/).
- Sign-in is GitHub only, through a GitHub App. It is open to any GitHub account unless
  `AIDW_ALLOWED_GITHUB_ORGS` or `AIDW_ALLOWED_GITHUB_LOGINS` is set, and the server warns at every
  start while it is open.
- Runtime secrets (the organization's model credential and each user's GitHub tokens) are AES-GCM
  rows in the database, sealed with `AIDW_CONFIG_SECRET_KEY`. The product no longer reads Azure Key
  Vault.
- The agent refreshes GitHub user tokens before they expire, for long and headless runs.
- eslint-plugin-sonarjs code-smell rules grade as maintainability instead of security.
- Code Health measures C# duplication. jscpd was asked for a format it does not know, so .NET code
  was never checked for duplication; a .NET repository's duplication score may now drop.
- Sandbox image reduced from 13.6 GB to 10.6 GB.
- Sandbox images from a registry must be pinned by digest; local image names are never pulled.
- `AIDW_SANDBOX_IMAGE` and `AIDW_TEMPLATES_DIR` are environment-only: Org Settings can no longer
  change which image or templates a session uses.
- Agent and frontend images rebuilt on minimal chiselled Ubuntu bases (about 250 MB each); the
  sandbox is about 5.9 GB unpacked (6.6 GB while it carried OWASP ZAP, its Java runtime and
  Lighthouse, which now run in the appscan container).
- Image names are `ratifyr-frontend`, `ratifyr-agent` and `ratifyr-sandbox`.
- The app uses a bundled Noto Sans and builds without network access to Google Fonts.

### Removed

- The scanners, their baked vulnerability databases and the semgrep rule packs from the sandbox
  image, and its `SCANBASE_IMAGE` and `CODESCAN_IMAGE` build arguments: they run in the scan box.
- OWASP ZAP, its Java runtime, Lighthouse, the UI probe and the platform semgrep rule pack from the
  sandbox image, with ratifyr's own copies of the route probe, the production route check, the ZAP
  plan and report code and the static design checks: they come from ratifyr/images (appscan runs
  the running-app checks; codescan holds the design checks and the rule pack).
- The Entra ID sign-in provider and App Roles.
- The Claude subscription-token credential. A pasted subscription token is refused; use an
  Anthropic API key.
- The Azure Container Apps template (`infra/`) and its CI check. It provisioned Azure SQL Database,
  which releases after the last SQL Server release no longer use; see
  [docs/DEPLOY-AZURE.md](docs/DEPLOY-AZURE.md).

### Fixed

- Every route sets a page title; tables use tabular figures; every control meets a 24 px target
  size; status changes are announced to screen readers.
- Self-hosting: `scripts/selfhost-init.sh` works before a release and with self-built images, and
  tracing no longer prints every span to the agent's log by default.
- Code Health scores no longer vary between runs of the same commit: semgrep runs with a fixed
  per-rule timeout and never skips the rest of a file after a timeout.

### Security

- Admins and allowlist entries can match the immutable GitHub id (`id:<number>`); bare logins
  still match and trigger a warning at every start.
- Access is re-checked after sign-in: the admin and allowlist rules on every request, organization
  membership at token refresh and at least every 15 minutes.
- A cached organization result is honoured for at most 30 minutes during a GitHub outage.
- Sandbox hardening: setuid and setgid bits stripped except `sudo`, all capabilities dropped but
  four, and a seccomp profile.
- Dependencies updated, clearing 153 known vulnerabilities, and semver raised to 7.8.6 and 6.3.2
  (CVE-2026-137201, a slow range parse). One advisory remains open, zod 3.x,
  as the vendor-blocked exception described in [SECURITY.md](SECURITY.md).
- Complexity, duplication and static-analysis findings fixed across the codebase.
- The final branch check before a pull request accepts only the platform's own provenance line
  in `AGENTS.md`, not any edit to it.
- Super-linear regular expressions rewritten; downloads in release tooling are https-only.
- Vendor telemetry and update checks off for semgrep and the .NET SDK's vulnerability check too;
  a release-time network capture proves no image contacts a telemetry host.
- The web app sends a Content-Security-Policy on every page: scripts run only with a nonce minted for
  that request, and no other site may frame it. Every answer also carries `X-Content-Type-Options:
  nosniff`, a `Referrer-Policy` and `X-Frame-Options: DENY`.
- Styles, too, come only from the app's own stylesheets: production pages allow no inline style. Plan
  diagrams are drawn by the platform's Mermaid renderer at the plan check and shown as images (the browser
  no longer loads Mermaid, and with it the ELK layout engine leaves the web app). Wireframes, the Metrics
  Report and the Code Health report open as sandboxed pages of their own that run no script.
