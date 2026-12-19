# Sandbox image: Agent Plugin content

This directory builds the per-session sandbox container that runs the coding-agent CLI headless
(Claude Code by default, GitHub Copilot CLI as the alternate provider).

**This image is redistributed** (SaaS + on-prem customers). Every shipped component's licence is
inventoried in the image's generated `/licenses/THIRD-PARTY-NOTICES.md`, whose hand-written preamble
is [scripts/image-notices/sandbox.md](../../scripts/image-notices/sandbox.md), with the licence texts at
`/licenses/<tool>/`. No scanner ships here: the full check runs in a scan box from ratifyr/images'
codescan image, and the quick checks' bandit and lint tree are mounted read-only from that image at
run time (agent/src/sandbox/scan_box.py). Adding a binary to the Dockerfile means adding its
notices row AND its licence under `/licenses/`.
`plugins/ai-dev-workflow/` (this project's own first-party skill pack) and `plugins/vendor/`'s
nine third-party skill packs both end up at `/opt/ai-dev-workflow-plugins/` in the image, but they
get there differently:

```
plugins/
  .claude-plugin/marketplace.json      # local marketplace root
  ai-dev-workflow/                     # first-party skill pack (this repo's own) -- committed
  vendor/vendor-lock.json              # provenance record for the vendored packs -- committed
  vendor/fetch-vendor-plugins.sh       # fetches + curates them at Docker build time -- committed
  vendor/wrappers/<source-slug>/       # authored .claude-plugin/plugin.json for packs whose
                                        # source ships none -- committed (tiny, not vendored)
  vendor/<source-slug>/<name>/         # the fetched packs themselves -- NOT committed, see
                                        # .gitignore; Dockerfile's `fetch` stage runs
                                        # fetch-vendor-plugins.sh to (re)populate this at build time
```

`ai-dev-workflow/` is copied into the image directly (`Dockerfile`'s
`COPY plugins/ai-dev-workflow/ ...`). `vendor/`'s nine packs are fetched at their latest upstream commit
and curated (stripped files, patched paths, extra license files -- see `vendor-lock.json`) by
`fetch-vendor-plugins.sh`, run as a Docker `RUN` step, never at session runtime -- a live sandbox
session runs untrusted repos and must stay network-independent, the same reason this image already
bakes Playwright's browser and the semgrep/OSV/Trivy databases at build time instead of per-session.

`plugins/` also doubles as a local Claude Code marketplace for dogfooding (see below); that only
needs the vendored content present on disk locally, so run the fetch script once yourself first:

```
sh agent/sandbox-image/plugins/vendor/fetch-vendor-plugins.sh
```

(No argument: writes plugin content as siblings of `vendor-lock.json`, same layout it has inside
the image, so `/plugin marketplace add` below sees byte-identical content either way.)

The in-container path (`/opt/ai-dev-workflow-plugins`) must stay in sync with
`agent/src/config.py`'s `COPILOT_PLUGIN_ROOT_IN_CONTAINER`/`COPILOT_PLUGIN_DIRECTORIES` —
`copilot_chat_model.py` passes that list as `plugin_directories` on every sandboxed session.

## Who runs what (Auth Phase 3a)

Two users share the sandbox. The platform runs as `vscode`. Everything that executes repo content
runs as a separate `agent` user (uid 2001, group `aidw`): the agent CLIs, installs, builds, tests,
Playwright, the app and the scanners. The platform never executes repo content as `vscode`.

- **The launcher.** `vscode` reaches `agent` only through `/opt/aidw/bin/run-as-agent`, the one
  sudoers entry (`sudoers.d/aidw`). Usage: `run-as-agent <run|verify|app|cli> -- <command>`. The
  environment is rebuilt from scratch in every mode, with `no_new_privs`. `verify` has a root-only
  `PATH` and a fresh `HOME`. `app` adds the app's env file. `cli` is the only mode that carries the
  CLI credentials.
- **Platform execs.** `exec_in_sandbox(..., runs_as=...)` is required on every call (`platform`,
  `agent`, `agent:verify`, `agent:app`, `agent:cli`); there is no `trusted` flag. A platform exec
  has a clean environment, a root-only `PATH` and a pinned git dir (`GIT_DIR=/workspace/repo.git`).
  The `pipeline_layout` self-check fails on an exec with no `runs_as`.
- **Git.** The git dir is `/workspace/repo.git` (`vscode:aidw`, 0750): the agent reads it and can't
  write it. The `.git` file in the work tree is not used by the platform. Only the platform commits.
- **Tree writes.** The platform writes into the work tree through `/opt/aidw/bin/tree-write`, which
  refuses symlinked path components.
- **Secrets.** They live in `/home/vscode` (0700), which the agent can't enter: the app's env files
  (`/home/vscode/aidw-env/app.env` for `app` mode, `config.env` -- person-set or -confirmed
  ordinary values only -- for `run` mode; a RAM-only tmpfs the provider mounts), the fake IdP's key,
  config (with its client and mint secrets), pid and log, and platform scratch
  (`/home/vscode/tmp`). The IdP's public certificates are in `/run/aidw/idp`. The CLI credential
  and the git push token stay in the container env that only `vscode` processes see. Secret
  payloads travel on exec stdin on local Docker, not in argv. Known secret values are masked in run
  events and logs.
- **The booted app's own environment is not contained.** App secrets never enter an agent turn's
  or a `run`/`verify`-mode process's own environment, or any on-disk file. But a running app runs
  as `agent`, so any process of that uid can read its environment through `/proc/<pid>/environ`.
  That is the same risk class as the app's own AI-written code holding its env. Use test or
  non-production credentials for every app value.
- **Network (local Docker).** The host applies an iptables rule from outside the sandbox, at
  provision and at every reattach: loopback, established traffic and DNS are allowed; 10/8,
  172.16/12, 192.168/16, 169.254/16, 100.64/10 and all non-loopback IPv6 are rejected. So neither
  user can reach the agent server, the cloud metadata address or a private peer. The entrypoint
  waits for `/run/aidw/net.ok` before bootstrap. ACI is disabled, so no sandbox runs there.
- **Sweep.** After a CLI turn and before every measurement, the platform kills every `agent`
  process. The fake IdP is a `vscode` process and survives it.
- **Turn watchdog.** During a CLI turn, about once a minute, the platform kills any non-shell process
  the CLI started that is older than `AIDW_AGENT_PROCESS_MAX_SECONDS` (default 1200, 0 = off). It
  never kills the CLI, a shell, the app, or another turn's processes (`cli_agent_exec.watchdog_command`).
- **Root-owned tools.** `/opt/aidw` is root-owned, except `tools/{mise,python,dotnet}` and `cache`,
  which the agent owns.
- **Config declarations.** `/usr/local/bin/aidw-config` (root-owned, run as its caller) is how the
  coding agent declares the config settings its code reads (`declare`: one JSON line in
  `agent-work/config-declarations.jsonl`, harvested after the turn) and gets the confirmed ordinary
  values for its own test runs (`eval "$(aidw-config env)"`). It never takes a secret's value. Its
  test is `hooks/aidw-config.test.mjs`, run in the image.

The design is the spec's T2–T5 (`docs/superpowers/specs/2026-10-04-app-auth-rbac-design.md`); the
as-built notes and known limitations are under "Open items by phase", Phase 3a. The launcher's
test is `test/run-as-agent.test.sh` (needs Docker). The turn watchdog's test is
`test/watchdog-scope.test.sh` (needs Docker and uv).

## Adding a first-party skill

1. Invoke `skill-creator` targeting `plugins/ai-dev-workflow/skills/<name>/` directly — no
   separate "move into plugin" step.
2. Run its full draft -> test cases -> eval-viewer review -> iterate loop. The eval workspace
   lands as a sibling `<name>-workspace/` dir — already excluded by `.dockerignore`/`.gitignore`.
3. Dogfood-verify in Claude Code (already installed via the local marketplace:
   `/plugin marketplace add <repo>/agent/sandbox-image/plugins`, then
   `/plugin install ai-dev-workflow@ai-dev-workflow-local`), then verify inside a real sandbox
   using the spike technique below before relying on it in the pipeline.
4. Commit only `plugins/ai-dev-workflow/**` — never the `-workspace/`/`evals/` siblings.

## Adding a command or MCP server

- **Command**: add `plugins/ai-dev-workflow/commands/<name>.md` with required frontmatter --
  auto-discovered, no build change needed.
- **MCP server**: add/extend `plugins/ai-dev-workflow/.mcp.json`; re-run the spike technique below
  scoped to that server before trusting it, since `${CLAUDE_PLUGIN_ROOT}` templating is
  Claude-Code-specific and its Copilot CLI equivalent is unconfirmed.

## Vendoring a 3rd-party skill pack

1. Add an entry to `plugins/vendor/vendor-lock.json`: `name`, `sourceUrl`, `sourcePath`, `ref`,
   `reviewedSha` (the commit you reviewed the curation against -- builds fetch latest, this is the
   break-glass `VENDOR_REFS` pin), `vendoredAt`, `vendoredBy`, `destDir` (where
   it lands under `plugins/vendor/`), and `notes` explaining any judgment calls (license scoping,
   what got stripped and why).
2. Copy `.claude-plugin/plugin.json`, `commands/`, `skills/` and the plugin's own hooks from the
   source -- hooks SHIP (since 2026-10-05), but only once each one's on/off or mode is decided per
   turn by the server (an env var set in `claude_chat_model._plugin_hook_env_prefix`, covered by the
   `AIDW_PLUGIN_HOOKS_OFF` kill switch) and any one-shot prompt it makes (e.g. a statusline nudge) is
   pre-set in the image. Strip/reject MCP servers (`.mcp.json` -- the guards fail the build), LSP
   config, a plugin `bin/`, and anything interactive/unvalidated in a headless pipeline. List every stripped path explicitly in the entry's `stripped_paths`
   array (relative to `sourcePath`) rather than leaving it as prose a script can't act on.
3. If the source's own file needs a path rewrite to work from this image's in-container location
   (Copilot CLI does not reliably report a skill's own base directory the way Claude Code does),
   add it to the entry's `patches` array (`files`/`find`/`replace`/`reason`) -- this IS allowed,
   unlike the old rule here: a hardcoded path rewrite is a mechanical necessity, not an edit to the
   skill's own guidance. Never patch anything beyond what's needed to resolve at the right path or
   remove a reference to something `stripped_paths` just deleted.
4. If the source ships license/attribution files OUTSIDE `sourcePath` that need to travel with the
   vendored copy (e.g. a root-level `LICENSE`), list them in `extra_files` (`from`/`to`).
5. If the source has no `.claude-plugin/plugin.json` of its own, author one fresh under
   `plugins/vendor/wrappers/<source-slug>/plugin.json` (this file IS committed -- it's this
   project's own small authored content, not vendored) and set the entry's `wrapper` field to its
   path.
6. Add the new entry's clone/curate/patch steps to `fetch-vendor-plugins.sh` itself (the script is
   not JSON-driven -- a small fixed set of plugins doesn't earn a generic config reader; write the
   steps as a new block matching the existing ones, with `clone_latest`), add a `check_plugin` line
   and its referenced skills/commands/agents to the script's `require` list (the guards that fail
   the build when upstream changes under us), then add its `destDir` to `.gitignore` alongside the
   existing vendor lines.
7. Register a `marketplace.json` entry and append its in-container path to
   `agent/src/config.py`'s `COPILOT_PLUGIN_DIRECTORIES`.
8. **Verify by actually running the script**: `sh fetch-vendor-plugins.sh /tmp/vendor-verify` and
   inspect the output, or run it in place and confirm `git status` shows no unexpected changes to
   the other plugins. Then re-verify via the spike technique below before merging.

## Agent CLIs are locked; skill packs track latest (`tools.lock.json`, `VENDOR_REFS`)

The agent CLIs are pinned in `agent/src/sandbox/tools.lock.json` (version plus per-architecture
sha256), which the build reads through the `src` build context. The Copilot CLI is baked from it,
with its `LICENSE.md` fetched at the same tag and checked against the lock (its section 2 grant makes
shipping that text a condition). The Claude Code CLI and Azure Functions Core Tools are **not in the
image**: the host installs the locked version into a root-owned volume each session mounts read-only
at `/opt/aidw/tools-ro/<tool>`, and the image carries only the links `/usr/local/bin/claude` and
`/usr/local/bin/func` into it (`agent/src/sandbox/tools_installer.py`; docs/SANDBOX.md, On-demand
installs). To bump one, change its version and every hash in the lock together.

Every vendored skill pack is fetched at its upstream HEAD in the Dockerfile's "latest upstream"
section near the end, so a refresh (`AIDW_LATEST_REFRESH`, passed by `dev.ps1` and CI) rebuilds only
those tail layers. The build checks:

- **Flag contract** -- `claude --help` / `copilot --help` must still list every flag
  `claude_chat_model.py` / `copilot_chat_model.py` pass (whole-token match); the build fails otherwise.
  The Claude half runs the locked native binary from a BuildKit cache mount, never an image layer.
- **Copilot tarball and licence** -- verified against the lock's sha256s.
- **Skill packs** -- `plugins/vendor/fetch-vendor-plugins.sh` fails the build when upstream breaks a
  curation assumption: a required skill/command/agent renamed or removed, a changed plugin `name`,
  an MCP/LSP server/settings/userConfig/dependencies declaration, an unexpected plugin-root entry
  (e.g. a `bin/` that would land on the Bash tool's PATH), a patch that stopped applying, or a
  vendored agent still pinning its own `model:`. Then `claude plugin validate` runs on every plugin dir.
- **Provenance** -- `/opt/aidw/tools/agent-clis.json` records the CLI versions and every pack's
  resolved commit (also `/opt/ai-dev-workflow-plugins/vendor/resolved.txt`); CI prints it to the
  deploy run's summary.
- **Promotion** -- CI builds the sandbox on `dev` only (tagged `:<sha>` and `:tree-<sandbox tree
  hash>`); `main` retags dev's exact image instead of rebuilding, and an existing `:<sha>` is never
  rebuilt, so a rollback re-run gets the old bytes back.

**Break-glass pins** (no code edit): `--build-arg VENDOR_REFS=caveman=<sha>,impeccable=<sha>`
(each pack's last human-reviewed commit is `reviewedSha` in `vendor-lock.json`). Standing pin:
the Dockerfile's `VENDOR_REFS` default holds ponytail at v5.2.0, since v5.3.0+ declares an
unvalidated `userConfig` (ledger plus optional webhook) -- an override must carry that pin along.

**Path trust**: `/opt/ai-dev-workflow-plugins` is root-owned and read-only in the image (the
sandboxed session's `vscode` and `agent` users can read curated plugin content but never write or
tamper with it), whichever versions were fetched.

## RTK output compression (`AIDW_RTK_STAGES`)

[RTK](https://github.com/rtk-ai/rtk) rewrites the agent's own Bash commands (`npm test` ->
`rtk npm test`) so build/test/git/lint output reaches the model compressed -- failures and errors
kept, noise dropped. Wiring: `hooks/rtk-pretooluse.mjs` is a PreToolUse(Bash) hook in
`/etc/claude-code/managed-settings.json` that hands the command to `rtk hook claude`, but only when
the server set `AIDW_RTK=1` for the turn (`config.RTK_STAGES`: the code-fix loops; empty = off).

What it never touches, by design: any command with a pipe or file redirect (that output is being
captured -- e.g. the tee'd test log `ac_coverage_gate` parses), and the commands excluded in
`~/.config/rtk/config.toml` (file readers whose exact text the agent edits from, `git diff/show`
under the review skills, playwright/dotnet test report producers, curl). Gates never go through it:
they run their own commands, not the agent's Bash tool. Telemetry is disabled; `rtk gain` inside a
container shows what it saved. Claude provider only for now.

## Confirming a plugin change actually reaches the sandbox (the "spike" smoke test)

Doc rot fix (Phase E audit M-8): this section used to describe connecting to a persistent
`copilot --server` process over a published port via the Python SDK (`RuntimeConnection.for_uri`,
`CopilotClient`, `client.create_session(...)`). That whole mechanism was retired by Part 1's
per-turn CLI-exec rewrite -- there is no server, no port, and no SDK any more (see
`sandbox/provider.py`'s own module docstring). A "session" today is nothing but a `docker exec`
running the real `copilot`/`claude` binary once per turn, so verifying plugin content means
execing that same binary directly, the same way the real pipeline does.

Every finding below came from a real Docker build + a real CLI exec inside the container, not
documentation-reading -- repeat this whenever a plugin-loading assumption needs re-checking:

1. Build under a throwaway tag so `DEFAULT_IMAGE`/`latest` are untouched:
   `docker build --pull --build-context src=agent/src --build-context repo=. -t ratifyr-sandbox:spike agent/sandbox-image`
   from the repository root (always `--pull`: the
   .NET SDK base image floats on security patches, and a cached base layer silently keeps an old
   runtime).
2. Run it with a real credential and no published port -- entrypoint.sh's steady state is
   `exec sleep infinity` (nothing ever listens on a port), and `REPO_CLONE_URL` can stay unset to
   get a bare sandbox with no target repo:
   `docker run -d --rm --name spike -e AGENT_PROVIDER=copilot -e COPILOT_GITHUB_TOKEN=... ratifyr-sandbox:spike`
   (swap in `-e AGENT_PROVIDER=claude -e ANTHROPIC_API_KEY=...` to spike the Claude side instead).
3. `docker exec` straight into it and run the CLI one-shot, pointed at the plugin directory under
   test, e.g. `docker exec spike copilot -p "<prompt>" --plugin-dir /opt/ai-dev-workflow-plugins/ai-dev-workflow`
   (Claude: `docker exec spike claude -p "<prompt>" --plugin-dir ...`) -- see
   `copilot_chat_model.py`/`claude_chat_model.py`'s own `_agenerate_inner` for the exact current
   flag set (`--available-tools`/`--excluded-tools`, `--mode`/`--permission-mode`, `--agents`/
   `--agent`, ...). No SDK, no client library, no session object to construct -- the CLI binary is
   the whole surface now. Send a prompt that should only succeed if the skill/tool/server actually
   loaded.
4. Always pair a positive test with a negative control (same prompt, the mechanism unset) to rule
   out a lucky/hallucinated match.

### Known findings from the last full spike run (do not re-derive)

- `--plugin-dir` must point at the **plugin root** (containing `.claude-plugin/plugin.json`), not a
  scannable parent -- confirmed working exactly as designed.
- Tool filter entries (`--available-tools`/`--excluded-tools` on Copilot; `--tools`/
  `--disallowedTools` on Claude) must be **source-qualified**: `"builtin:<name>"`, `"mcp:<name>"`,
  `"custom:<name>"` -- bare names like `"write"` are not a real filter target.
- **Blocklisting write-capable tools is unsafe/incomplete.** With write access granted
  (`autopilot`/`bypassPermissions`), excluding `builtin:create` alone still let the model write via
  `builtin:bash` (shell redirection); excluding `create`+`bash` still let it through via
  `builtin:edit`; excluding all three still let it through via a fourth tool, `builtin:apply_patch`.
  **Use an allowlist (`--available-tools`) for every read-only stage instead** -- confirmed to work
  cleanly (see `agent/src/config.py`'s `READ_ONLY_AVAILABLE_TOOLS`).
- There is no pre-tool-use hook on either CLI. The old SDK's `hooks={"on_pre_tool_use": ...}`
  (fired for every attempted tool call, useful for logging) has no CLI-exec equivalent for either
  provider -- both provider modules say so explicitly and defer entirely to Layer 2
  (`gates/write_scope_gate.py`'s post-hoc diff check) instead. Don't design a new mechanism around
  a pre-tool-use hook existing here; it doesn't.
- Per-call token usage no longer streams live during a session. Each turn's real usage comes back
  once, in the CLI's own terminal output at the end of that turn (Claude's `--output-format json`/
  `stream-json` terminal object's `usage`/`total_cost_usd`; Copilot's JSONL stream's own terminal
  line) -- not a live per-tool-call event the way the old SDK's `SessionEventType.ASSISTANT_USAGE`/
  `SESSION_USAGE_INFO` events worked. Still a real, measured number either way (no estimate/
  heuristic fallback needed) -- but nothing to read until the turn actually finishes.
