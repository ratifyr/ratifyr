# Configuration

ratifyr needs six values before it can start. Everything else has a working default and is changed
in the app, under **Settings**, once you are signed in.

Both processes read the environment: the repo-root `.env` locally (anything set in the shell wins),
compose's `.env` on a self-host, and on a container platform the app definition (Azure Container
Apps can fill them from Key Vault references). The product itself reads no Key Vault. Restart after changing an environment value.

## 1. Required: six values in `.env`

| Variable | What it is |
|---|---|
| `AUTH_GITHUB_ID` | The GitHub App's Client ID (`SELF_HOSTING.md` step 1). Sign-in and repository access. |
| `AUTH_GITHUB_SECRET` | The GitHub App's client secret. The agent uses the same pair to refresh users' tokens during long runs. |
| `AIDW_ADMIN_GITHUB_LOGINS` | The first admins, who can open Settings: `id:<number>` entries, comma-separated (`gh api users/<login> --jq .id`). They always stay admins. |
| `AUTH_SECRET` | Random. Seals sign-in sessions. |
| `AIDW_AGENT_SHARED_SECRET` | Random, the same for both processes. The agent refuses every call without it. |
| `AIDW_CONFIG_SECRET_KEY` | Random, URL-safe base64. Seals the secrets the app stores in the database. Never stored there: back it up with the database. |

Generate each random value with one of:

```text
openssl rand -base64 32
PowerShell: $b=[byte[]]::new(32);[Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($b);[Convert]::ToBase64String($b)
```

`AIDW_CONFIG_SECRET_KEY` needs the URL-safe form: `head -c 32 /dev/urandom | base64 | tr '+/' '-_'`,
or add `.Replace('+','-').Replace('/','_')` to the PowerShell line. `scripts/selfhost-init.sh` writes
all three random values on a self-host.

Use `id:<number>`, not a login, in every admin or sign-in list: GitHub frees a renamed login for
anyone to register, who would then match. The frontend warns about every bare login it finds.

## 2. Everything else: Settings

- **Settings → Organization**: the coding agent (Claude or GitHub Copilot) and its key, and the
  license.
- **My settings** (every signed-in person, for themselves): their own Claude subscription token,
  from `claude setup-token`. A Claude session runs on the token of the signed-in person who opened it
  or acted on it last (a review action, a retry), else on the organization's Anthropic API key. With
  no organization key at all, each person who saves a token can still run Claude sessions.
- **Settings → Advanced**: every runtime setting, each with what it controls, what changing it does
  and its valid range. **Sign-in and admins** comes first: who may sign in (GitHub organizations,
  people), more admins, and an organization whose owners are admins. Sign-in is open to anyone with
  a GitHub account who can reach the app until you restrict it there.

A value saved in Settings applies to sessions that start after the save (a running session keeps
the values it started with); a change to who may sign in or who is an admin applies within a minute.
Admins listed in `.env` stay admins whatever is saved, so nobody can lock the deployment out.

**Environment fallbacks.** Before anything is saved, each setting takes its value from an
environment variable if one is set, else its default. The variable names are on the Settings page
and in `agent/src/config.py`'s `_SETTINGS` table (the same table the page is built from). They are
for headless runs and automated deployments; a value saved in Settings wins. Three fallbacks have
names of their own: `ANTHROPIC_API_KEY` (Claude) and `GITHUB_TOKEN` (Copilot) when no key is saved on
Settings → Organization, and `AGENT_PROVIDER` when no provider is. The sign-in and admin lists
(`AIDW_ALLOWED_GITHUB_ORGS`, `AIDW_ALLOWED_GITHUB_LOGINS`, `AIDW_ADMIN_GITHUB_ORG`, plus the admin
list) fall back to the frontend's environment, which is where compose sets them.

**Secrets created while running** (the org's coding-agent key, each user's GitHub token pair, each
user's own Claude subscription token, repo config values) are AES-GCM rows in the database (`dbo.platform_secrets`, `dbo.repo_config_secrets`)
sealed with `AIDW_CONFIG_SECRET_KEY`. Back up the database and the key together. To rotate the key,
stop the agent, run `cd agent && uv run python -m src.config_secrets rekey OLD NEW` (it refuses
while an agent runs), then start it with the new key.

## 3. Optional startup values (environment only)

Set these only when a default does not fit your deployment. Values shown are the defaults.

```bash
# ── GitHub ──────────────────────────────────────────────────────────────────────────────────────
AUTH_GITHUB_ENTERPRISE_URL=       # GitHub Enterprise Server base URL (frontend sign-in); empty = github.com

# ── Frontend ↔ agent wiring ─────────────────────────────────────────────────────────────────────
AGENT_URL=http://localhost:8123   # where the frontend reaches the agent API
# Public URL of the frontend (Auth.js). https:// unless loopback: the frontend refuses to start on a
# plain-http AUTH_URL that is not localhost/127.0.0.1/[::1] (src/lib/auth-url.ts). Unset = derived
# from the request, which needs AUTH_TRUST_HOST=true behind a proxy.
AUTH_URL=
AUTH_TRUST_HOST=
PORT=8123                         # agent API listen port

# ── Database ────────────────────────────────────────────────────────────────────────────────────
# PostgreSQL (agent/src/db/conn.py). Boot values: read from the environment only, never in Settings,
# because the settings themselves live in this database.
AIDW_DB_HOST=postgres
AIDW_DB_PORT=5432
AIDW_DB_NAME=ratifyr
AIDW_DB_USER=ratifyr_app          # the agent's role; it refuses to boot as a superuser, an owner or a member of the
                                  # owner role (/healthz "refused", every route a 503 with the reason)
AIDW_DB_PASSWORD=
AIDW_DB_SSLMODE=prefer            # libpq sslmode; require or verify-full for a server across a network
AIDW_DB_CONNECT_TIMEOUT_SECONDS=5 # how long one connection attempt may take (agent, migrate and the move)
# Read only by the one-shot migrate service (agent/src/db_bootstrap.py) and the move, never by the agent.
AIDW_DB_OWNER_USER=ratifyr_owner  # owns the database and its tables, and runs the migrations
AIDW_DB_OWNER_PASSWORD=
POSTGRES_PASSWORD=                # the superuser postgres: creates both roles and the database (migrate only)

# SQL Server: only the source of the one-time move (src/move_from_sqlserver.py, compose's `move` service;
# SELF_HOSTING.md "Upgrade"). While any of AIDW_SQL_SERVER, AIDW_SQL_USER or MSSQL_SA_PASSWORD is set, the agent
# waits for the move and writes nothing until it is done: with AIDW_DB_PASSWORD unset, or while no moved table in
# PostgreSQL holds a row. /healthz reports "needs-move" and every other route answers 503 with the steps.
# Three connection modes. AIDW_SQL_AUTH picks one; unset = azure-token when AZURE_SQL_SERVER is set,
# else sql-login when AIDW_SQL_USER is set, else windows.
AIDW_SQL_AUTH=                    # windows | azure-token | sql-login
# azure-token (hosted): Entra token from the managed identity (DefaultAzureCredential).
AZURE_SQL_SERVER=
AZURE_SQL_DATABASE=
# windows (local dev): trusted connection.
AIDW_SQL_LOCAL_SERVER=localhost
AIDW_SQL_LOCAL_DATABASE=Ai-Dev-Workflow
# sql-login (self-host compose): the non-sa login a SQL Server release's migrate service created.
AIDW_SQL_SERVER=mssql             # host[,port]
AIDW_SQL_DATABASE=ratifyr
AIDW_SQL_USER=
AIDW_SQL_PASSWORD=
AIDW_SQL_TRUST_SERVER_CERTIFICATE=yes  # no = verify the server's TLS certificate (a CA-signed one)
# Read only by a SQL Server release's migrate, never by the agent.
MSSQL_SA_PASSWORD=

# ── Sandbox ─────────────────────────────────────────────────────────────────────────────────────
SANDBOX_PROVIDER=local            # local (Docker). `azure` is accepted but DISABLED (see below)
AIDW_SANDBOX_IMAGE=               # empty = the published default, pinned by digest. A registry image
                                  # needs @sha256:<digest> or provisioning refuses it; a bare local
                                  # name (ratifyr-sandbox:latest, which dev.ps1 sets) is used only if
                                  # present, never pulled. Environment only: it decides what code runs.
AIDW_SCAN_IMAGE=                  # the image the full scan's boxes run (docs/SANDBOX.md "The scan box");
                                  # empty = ratifyr/images' codescan, pinned by digest. Same rules as
                                  # AIDW_SANDBOX_IMAGE. Environment only: it decides what the gates see.
AIDW_APP_SCAN_IMAGE=              # the image the running-app checks run in, beside the sandbox (route
                                  # probes, Lighthouse, the UI probe, ZAP); empty = ratifyr/images'
                                  # appscan, pinned by digest. Same rules as AIDW_SANDBOX_IMAGE.
AIDW_TEMPLATES_DIR=templates      # the ratifyr/stacks checkout (stacks.json + files copied into repos);
                                  # relative = the agent directory (agent/templates, /app/templates in the
                                  # image). Checked at startup; see SELF_HOSTING "Bring your own stacks"
AIDW_TOOLCHAIN_LOG=agent/agent-work/toolchain.jsonl  # host-side "what did bootstrap install" log
# Build args of agent/Dockerfile and env of agent/fetch-templates.sh (not runtime settings):
# TEMPLATES_REPO=                 # another repo URL or local clone path; the lock's sha still applies
# TEMPLATES_REF=                  # a fork's own ref; then the lock's sha does not apply

# Gate thresholds that stay environment-only: most are read inside the sandbox by its dependency-free
# check modules, and the agent passes its own value through to each session container.
MIN_COVERAGE_PERCENT=95.0         # line+branch coverage floor at minimal-code-to-green
MAX_DUPLICATION_PERCENT=3.0       # jscpd duplication ceiling (exit criterion 4)
# Near-duplicate test detection (ac_coverage_gate): two tests for one criterion count as ONE when
# their bodies are >= this similar AND they assert the same normalised targets.
MAX_TEST_BODY_SIMILARITY=0.92
MIN_DISTINCT_ASSERTIONS_PER_AC=2  # distinct assertion targets required once an AC has enough tests
MIN_TESTS_BEFORE_ASSERTION_CHECK=3  # assertion-diversity check only kicks in at this many tests
MIN_NON_E2E_TESTS_PER_AC=2        # sub-browser (unit/integration) tests per criterion at mctg
# Not settable here: codescan's AIDW_SEMGREP_RULES_DIR and AIDW_OSV_DB_DIR. The agent passes each scan-box run
# its own values (repo_scan.box_env): the rule packs at /opt/ratifyr/codescan/semgrep-rules (rule ids keep that
# path) and the OSV database from the scan-data volume, else the scan image's copy at /opt/ratifyr/data/osv.

# ── E2E / headless test mode ────────────────────────────────────────────────────────────────────
# 1 = frontend bypasses GitHub sign-in entirely (non-prod only). Never leave this on when verifying
# the platform's own sign-in.
AIDW_E2E_MODE=0
# PAT with clone+push scope on target repos; used by headless runs and the E2E-bypass frontend in
# place of a signed-in user's token.
E2E_GITHUB_TOKEN=
# Set by run_headless.py itself -- listed for completeness, don't set:
#AIDW_HEADLESS=1                  # marks the in-process run as headless (auto-approve gates)
#AIDW_RESUME=1                    # set by --thread resume; skips approved stages

# ── Frontend metrics-bar grade bands (letter-grade cutoffs, comma-separated) ────────────────────
METRIC_CCN_GRADES=5,10,15,20      # mean cyclomatic complexity, ascending (lower is better)
METRIC_COVERAGE_GRADES=80,70,50,30 # line coverage %, descending (higher is better)
METRIC_DUP_GRADES=3,5,10,20       # duplicated-code %, ascending (lower is better)
METRIC_LH_PERF_GRADES=90,75,60,40 # lighthouse performance score, descending
METRIC_A11Y_GRADES=95,90,80,60    # lighthouse accessibility score, descending

# ── Logging and telemetry ───────────────────────────────────────────────────────────────────────
AIDW_LOG_LEVEL=INFO
OTEL_TRACES_EXPORTER=             # none = tracing off; empty = OTLP when the endpoint below is set,
                                  # else every span printed to the agent's log (local dev's default)
OTEL_EXPORTER_OTLP_ENDPOINT=      # OTLP/HTTP collector: spans and trace-correlated logs go there

# ── Azure ACI sandbox provider: DISABLED since 2026-10-17 ───────────────────────────────────────
# `az container exec` passes no arguments or stdin and returns no exit code, so it can't run the
# sandbox's commands. SANDBOX_PROVIDER=azure starts the agent but every provision fails with that
# message. Read only if the provider is re-enabled (agent/src/sandbox/azure_aci.py is kept for that):
AZURE_RESOURCE_GROUP=
AZURE_ACI_LOCATION=
AZURE_ACI_IDENTITY=
AZURE_ACI_SANDBOX_IMAGE=
AZURE_ACI_REGISTRY_SERVER=
AZURE_ACI_REGISTRY_USERNAME=
AZURE_ACI_REGISTRY_PASSWORD=
AZURE_ACI_VNET_NAME=
AZURE_ACI_SUBNET_NAME=
AIDW_CACHE_SHARE=                 # Azure Files share for package caches; OFF unless set
AIDW_CACHE_STORAGE_ACCOUNT=
AIDW_CACHE_STORAGE_KEY=
```

## Upgrading from the Key Vault loader

`AZURE_CONFIG_VAULT_URI` is no longer read (both processes warn while it is set). Copy the six
required values from the vault into `.env` once, for example

```bash
az keyvault secret show --vault-name <vault> --name AUTH-SECRET --query value -o tsv
```

for each of them. The org's coding-agent key that lived in the former `<namePrefix>-vault` does not
carry over: an admin saves it once more on Settings → Organization.
