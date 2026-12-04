# Configuration catalog

Every variable the code reads. Both processes read them from the process environment: the
repo-root `.env` locally, and on Azure the Container Apps definition, which takes the secrets from
the `<namePrefix>-config` Key Vault as Key Vault references (`infra/main.bicep`; the secret name is
the variable with dashes, `AUTH_SECRET` -> `AUTH-SECRET`). The product itself reads no Key Vault.
Values shown are the code's own defaults — a variable you don't set behaves exactly as shown.

Three kinds of configuration (public-release design D15):

- **Boot values** — this file. Set before the process starts; restart after changing one.
- **Runtime settings** — `agent/src/config.py`'s table, edited live on Settings → Advanced.
- **Secrets created while running** — the org LLM credential, each user's GitHub token pair and
  repo config values. They are AES-GCM rows in the database (`dbo.platform_secrets`,
  `dbo.repo_config_secrets`) sealed with `AIDW_CONFIG_SECRET_KEY`. Back up the database and the key
  together. To rotate the key, stop the agent, then run
  `cd agent && uv run python -m src.config_secrets rekey OLD NEW` (it refuses while an agent runs),
  then start it with the new key.

Upgrading from the Key Vault loader (`AZURE_CONFIG_VAULT_URI`, no longer read): copy the vault's
values into `.env` once, for example

```bash
az keyvault secret list --vault-name <vault> --query "[?attributes.enabled].name" -o tsv |
  while read -r name; do
    echo "${name//-/_}=$(az keyvault secret show --vault-name <vault> --name "$name" --query value -o tsv)"
  done >> .env
```

The org LLM credential that lived in the former `<namePrefix>-vault` does not carry over: an admin
saves it once more on Settings → Organization.

```bash
# ── Secrets / identity (required for a real deployment) ─────────────────────────────────────────

# NextAuth JWT encryption secret (generate: `openssl rand -base64 32`).
AUTH_SECRET=

# GitHub sign-in (the only sign-in). Register a GitHub App -- callback URL
# <frontend>/api/auth/callback/github; repository permissions Contents and Pull requests read/write,
# Metadata read; organization permission Members read (for the org allowlist / org-owner rule);
# "Expire user authorization tokens" may stay on -- or an OAuth App as the fallback. Read by BOTH
# processes: the frontend signs users in, the agent refreshes a user's 8-hour token during long and
# headless runs (POST <github>/login/oauth/access_token, grant_type=refresh_token).
AUTH_GITHUB_ID=
AUTH_GITHUB_SECRET=
AUTH_GITHUB_ENTERPRISE_URL=       # GitHub Enterprise Server base URL (frontend sign-in); empty = github.com

# Who may sign in (frontend). Both empty = ANYONE with a GitHub account who can reach the URL can
# sign in and run code as the agent -- restrict with these or a private network.
AIDW_ALLOWED_GITHUB_ORGS=         # comma-separated orgs; an active member of any may sign in
AIDW_ALLOWED_GITHUB_LOGINS=       # comma-separated id:<number> (safe) or logins
# Platform admins (frontend).
AIDW_ADMIN_GITHUB_LOGINS=         # comma-separated id:<number> (safe) or logins
AIDW_ADMIN_GITHUB_ORG=            # owners of this org are admins too; empty = no org rule
# Use id:<number>, not a login: GitHub frees a renamed login for anyone to register, and that new
# owner would match. Find a number with `gh api users/<login> --jq .id`. The server warns at start
# for every bare login it finds. The two lists are re-read on every request, so removing someone
# takes effect on their next request (a removed allowlist entry signs them out); org membership and
# ownership are re-checked with GitHub when their token refreshes and at least every 15 minutes.

# REQUIRED (agent). Seals every secret the agent stores in the database (org LLM credential, users'
# GitHub tokens, repo config values): 32 random bytes, urlsafe base64. Never stored in the database.
AIDW_CONFIG_SECRET_KEY=

# REQUIRED. Shared secret the frontend sends on every agent API call (the AG-UI graph endpoint
# included). The agent is fail-closed: without it, every call is refused with 503. Same value on
# both sides (one file locally, two app configs in Azure). Network note: in Azure the agent's
# ingress is internal to its Container Apps environment (the ACI sandbox provider is disabled, so
# there are no sandboxes there); locally, Docker sandboxes CAN reach the host, so this secret is the
# guard there.
AIDW_AGENT_SHARED_SECRET=

# LLM credentials — the resolved provider picks which one is used. The org credential saved on the
# organization settings page (database secret store) wins; these env values are the fallback.
ANTHROPIC_API_KEY=
GITHUB_TOKEN=                     # Copilot provider credential (also generic GitHub API fallback)

# ── Frontend ↔ agent wiring ─────────────────────────────────────────────────────────────────────

AGENT_URL=http://localhost:8123   # where the frontend reaches the agent API
# Public URL of the frontend (Auth.js). https:// unless loopback: the frontend refuses to start on a
# plain-http AUTH_URL that is not localhost/127.0.0.1/[::1] (src/lib/auth-url.ts). Unset = derived
# from the request, which needs AUTH_TRUST_HOST=true behind a proxy (the hosted bicep sets it).
AUTH_URL=
AUTH_TRUST_HOST=
PORT=8123                         # agent API listen port

# ── E2E / headless test mode ────────────────────────────────────────────────────────────────────

# 1 = frontend bypasses GitHub sign-in entirely (non-prod only). The generated app's sign-in checks
# are unaffected: the run's sign-in posture decides enforcement, e2e's auth gate still probes the
# app signed out, and test personas sign in through the platform's fake Entra IdP.
# Never leave this on when verifying the platform's own sign-in.
AIDW_E2E_MODE=0
# PAT with clone+push scope on target repos; used by headless runs and the E2E-bypass frontend in
# place of a signed-in user's token.
E2E_GITHUB_TOKEN=

# ── Provider / sandbox ──────────────────────────────────────────────────────────────────────────

AGENT_PROVIDER=claude             # claude | copilot — env fallback; DB org_settings wins when set
SANDBOX_PROVIDER=local            # local (Docker). `azure` is accepted but DISABLED (see below)
AIDW_SANDBOX_IDLE_TIMEOUT=600     # seconds before an idle sandbox container is reaped; headless
                                  # runs export 86400 — export it yourself for long-paused UI runs
AIDW_SANDBOX_PROVISION_RETRY_ATTEMPTS=2
AIDW_SCAN_DATA_REFRESH_MAX_AGE_HOURS=24  # refresh the trivy/OSV databases at session start when older
                                  # (Org Settings-editable); 0 = never (no internet: the image's copy)
AIDW_SCAN_DATA_MAX_AGE_DAYS=14    # older scan data: a Quality-tab notice and its age in the report
AIDW_SANDBOX_IMAGE=               # empty = the published default, pinned by digest. A registry image
                                  # needs @sha256:<digest> or provisioning refuses it; a bare local
                                  # name (ratifyr-sandbox:latest) is used only if present, never pulled
AIDW_TOOLCHAIN_LOG=agent/agent-work/toolchain.jsonl  # host-side "what did bootstrap install" log
AIDW_TEMPLATES_DIR=templates      # the ratifyr/stacks checkout (stacks.json + files copied into repos);
                                  # relative = the agent directory (agent/templates, /app/templates in the
                                  # image). Env only. Checked at startup; see SELF_HOSTING "Bring your own stacks"

# Build args of agent/Dockerfile and env of agent/fetch-templates.sh (not runtime settings):
# TEMPLATES_REPO=                 # another repo URL or local clone path; the lock's sha still applies
# TEMPLATES_REF=                  # a fork's own ref; then the lock's sha does not apply

# Azure ACI sandbox provider: DISABLED since 2026-10-17. `az container exec` passes no arguments or
# stdin and returns no exit code, so it can't run the sandbox's commands. SANDBOX_PROVIDER=azure
# starts the agent but every provision fails with that message; run the agent with
# SANDBOX_PROVIDER=local on a Docker host. The settings below are read only if the provider is
# re-enabled (agent/src/sandbox/azure_aci.py is kept for that):
AZURE_RESOURCE_GROUP=
AZURE_ACI_LOCATION=
AZURE_ACI_IDENTITY=
AZURE_ACI_SANDBOX_IMAGE=
AZURE_ACI_REGISTRY_SERVER=
AZURE_ACI_REGISTRY_USERNAME=
AZURE_ACI_REGISTRY_PASSWORD=
AZURE_ACI_VNET_NAME=
AZURE_ACI_SUBNET_NAME=
AIDW_CACHE_SHARE=                 # Azure Files share for package caches; OFF unless set (SMB can
                                  # be slower than re-downloading — enable after measuring)
AIDW_CACHE_STORAGE_ACCOUNT=
AIDW_CACHE_STORAGE_KEY=

# ── Database ────────────────────────────────────────────────────────────────────────────────────

# Three connection modes (agent/src/db.py). AIDW_SQL_AUTH picks one; unset = azure-token when
# AZURE_SQL_SERVER is set, else sql-login when AIDW_SQL_USER is set, else windows. Boot values only,
# never Org Settings: the settings themselves live in this database.
AIDW_SQL_AUTH=                    # windows | azure-token | sql-login
# azure-token (hosted): Entra token from the managed identity (DefaultAzureCredential).
AZURE_SQL_SERVER=
AZURE_SQL_DATABASE=
# windows (local dev): trusted connection.
AIDW_SQL_LOCAL_SERVER=localhost
AIDW_SQL_LOCAL_DATABASE=Ai-Dev-Workflow
# sql-login (self-host compose): the agent's own non-sa login, created by the migrate service.
AIDW_SQL_SERVER=mssql             # host[,port]
AIDW_SQL_DATABASE=ratifyr
AIDW_SQL_USER=
AIDW_SQL_PASSWORD=
AIDW_SQL_TRUST_SERVER_CERTIFICATE=yes  # no = verify the server's TLS certificate (a CA-signed one)
# Read only by the one-shot migrate service (agent/src/db_bootstrap.py), never by the agent.
MSSQL_SA_PASSWORD=

# ── Headless runner (set by run_headless.py itself — listed for completeness, don't set) ────────

#AIDW_HEADLESS=1                  # marks the in-process run as headless (auto-approve gates)
#AIDW_RESUME=1                    # set by --thread resume; skips approved stages (metrics-exit
                                  # always re-judges regardless)
AIDW_LOG_LEVEL=INFO

# ── Deterministic gate thresholds (all optional; defaults shown) ────────────────────────────────

MIN_COVERAGE_PERCENT=95.0         # line+branch coverage floor at minimal-code-to-green
MAX_DUPLICATION_PERCENT=3.0       # jscpd duplication ceiling (exit criterion 4)
QUALITY_MAX_DUPLICATION_PERCENT=3.0  # same ceiling as seen by the remediation quality scan
# Near-duplicate test detection (ac_coverage_gate): two tests for one criterion count as ONE when
# their bodies are >= this similar AND they assert the same normalised targets. Raise toward 1.0
# to only catch verbatim copies; don't lower it — small tests share scaffolding legitimately.
MAX_TEST_BODY_SIMILARITY=0.92
MIN_DISTINCT_ASSERTIONS_PER_AC=2  # distinct assertion targets required once an AC has enough tests
MIN_TESTS_BEFORE_ASSERTION_CHECK=3  # assertion-diversity check only kicks in at this many tests
MIN_NON_E2E_TESTS_PER_AC=2        # sub-browser (unit/integration) tests per criterion at mctg
MIN_NON_E2E_TESTS_PER_AC_RED=0    # same check during the TDD-red phase (stubs allowed)
LIZARD_MAX_CCN=20                 # cyclomatic complexity: finding threshold
LIZARD_HIGH_CCN=25                # cyclomatic complexity: high-severity threshold
SECURITY_SEVERITY_FLOOR=medium    # semgrep/OSV findings below this never gate
AIDW_DEV_DEPENDENCY_GROUPS=dev,devDependencies,optional-dev  # osv dependency_groups meaning dev-only: a vuln ONLY there with no fixed version is a risk note, not a gate (empty: all gate)
HEALTH_MIN_SECURITY_COVERAGE=1.0  # below this fraction of security tools completing, score *= sqrt(fraction)
DOC_COVERAGE_MIN_PERCENT=50.0     # public-API doc-comment coverage floor
HEALTH_REGRESSION_TOLERANCE=2.0   # Code Health points a brownfield run may drop below its baseline before exit criterion 5 blocks merge
METRIC_REGRESSION_TOLERANCE=1.0   # line/branch coverage points a brownfield run may drop below its baseline before exit criterion 5 blocks merge
LIGHTHOUSE_PERF_MIN=0             # lighthouse performance floor for UI repos (0 = advisory only)
LIGHTHOUSE_A11Y_MIN=90            # lighthouse accessibility floor for UI repos
LIGHTHOUSE_BLOCKING_AUDITS=color-contrast,meta-viewport,target-size  # audit ids that block e2e on their own, whatever the score; meta-viewport and target-size only on routes the run touched (comma-separated; empty disables)
REPO_SCAN_CHURN_WINDOW_DAYS=365   # git-churn window for the maintainability subscore
REPO_SCAN_COVERAGE_TIMEOUT_SECONDS=600
AIDW_SEMGREP_RULES_DIR=/opt/aidw/semgrep-rules  # baked into the sandbox image
AIDW_OSV_DB_DIR=/opt/aidw/osv-db                # baked into the sandbox image
AIDW_SEMGREP_RULE_TIMEOUT_SECONDS=30  # semgrep --timeout per rule per file (with --timeout-threshold 0); 0 = no limit

# ── Metrics Report: floors, weights, final report gate (Org Settings-editable; defaults shown) ──

AIDW_CODE_HEALTH_FLOOR=80         # exit criterion 10: Code Health must reach this (0-100); brownfield too
AIDW_APP_HEALTH_FLOOR=80          # exit criterion 11: App Health must reach this (0-100) when the app can start
AIDW_APP_HEALTH_COVERAGE_WEIGHT=0.30      # App Health row weights -- normalised over the rows that apply,
AIDW_APP_HEALTH_PASS_RATE_WEIGHT=0.30     #   so they need not sum to 1
AIDW_APP_HEALTH_ROUTE_SECURITY_WEIGHT=0.15
AIDW_APP_HEALTH_A11Y_WEIGHT=0.15
AIDW_APP_HEALTH_DAST_WEIGHT=0.10          # n/a (weight redistributed) until DAST ships
AIDW_FRAMEWORK_DELIVERY_WEIGHT=0.7        # Framework Effectiveness: delivery vs first-pass rate
AIDW_FRAMEWORK_FIRST_PASS_WEIGHT=0.3
AIDW_REPORT_GATE_MAX_FIX_LAPS=2   # report_fix laps per run (none in YOLO)
AIDW_REPORT_GATE_E2E_FIX_LAPS=2   # e2e fix laps inside one report lap
AIDW_REPORT_GATE_MAX_MINUTES=60   # wall-clock budget across all report laps
AIDW_HOURS_PER_LOC_BASE=0.017     # estimated-hours-saved context (unscored): base hours per added line
AIDW_COMPLEXITY_HOUR_CCN_CEILINGS=5,10       # mean-CCN bucket ceilings for that estimate (ascending)
AIDW_COMPLEXITY_HOUR_MULTIPLIERS=1.0,1.3,1.6  # hours multiplier per bucket; one more than the ceilings
AIDW_REVIEW_OVERHEAD_FRACTION=0.175  # review overhead deducted from that estimate
AIDW_EXIT_PROMPT_TITLES_MAX=40    # approved story/plan-step titles the metrics-exit prompt lists (the rest are counted)
AIDW_APP_PUBLIC_URL=              # the app's public origin (https://host[:port]); makes the light report's SARIF/SBOM links absolute; empty = relative

# ── Lap caps, retries, timeouts (all optional; defaults shown) ──────────────────────────────────

TECH_STACK_MAX_CLARIFICATION_CYCLES=2
SPEC_MAX_CLARIFICATION_CYCLES=3
PLAN_MAX_CLARIFICATION_CYCLES=3
AC_TO_TESTS_MAX_CLARIFICATION_CYCLES=3
MINIMAL_CODE_TO_GREEN_MAX_CLARIFICATION_CYCLES=3
ADVERSARIAL_AUDIT_MAX_CLARIFICATION_CYCLES=2
EXIT_MAX_CLARIFICATION_CYCLES=2
E2E_MAX_FIX_CYCLES=8              # e2e fix-loop laps before the run escalates
E2E_APP_READY_TIMEOUT_SECONDS=120 # app boot wait before the suite runs
E2E_SUITE_TIMEOUT_SECONDS=1200    # playwright suite ceiling
TEST_HARDENING_MAX_FIX_CYCLES=4   # stable-regression fix laps before the gate ends the run
TEST_HARDENING_TOTAL_ATTEMPTS=3   # suite runs (Nx) for flake triage
AIDW_VERIFY_STALL_LAPS=2          # identical verify feedback this many laps in a row = stall
CLI_AGENT_TURN_TIMEOUT_SECONDS=5400  # one Claude CLI turn's wall ceiling inside the sandbox
AIDW_LLM_INFRA_RETRY_ATTEMPTS=3
AIDW_LLM_INFRA_RETRY_BACKOFF_SECONDS=5,20,60
EVAL_ATTEMPTS=3                   # skill-eval harness only
EVAL_TIMEOUT_SECONDS=900

# ── Frontend metrics-bar grade bands (letter-grade cutoffs, comma-separated) ────────────────────

METRIC_CCN_GRADES=5,10,15,20      # mean cyclomatic complexity, ascending (lower is better)
METRIC_COVERAGE_GRADES=80,70,50,30 # line coverage %, descending (higher is better)
METRIC_DUP_GRADES=3,5,10,20       # duplicated-code %, ascending (lower is better)
METRIC_LH_PERF_GRADES=90,75,60,40 # lighthouse performance score, descending
METRIC_A11Y_GRADES=95,90,80,60    # lighthouse accessibility score, descending

# ── Licensing (Org Settings-editable) ───────────────────────────────────────────────────────────

AIDW_LICENSE_ID=                  # the signed license token Bancroftway issued; empty = evaluation mode
                                  # (banner on every page, runs recorded as evaluation). Verified offline.
AIDW_LICENSE_FREE_USE=            # personal | non-profit | open-source: the free use LICENSE grants that this
                                  # deployment declares without a token; replaces the evaluation banner and is
                                  # recorded as free:<basis> in reports and provenance. A valid token wins.
AIDW_EDITION=self-hosted          # self-hosted | hosted -- written into each run's provenance line only

# ── Telemetry (optional) ────────────────────────────────────────────────────────────────────────

OTEL_TRACES_EXPORTER=             # none = tracing off; empty = OTLP when the endpoint below is set,
                                  # else every span printed to the agent's log (local dev's default)
OTEL_EXPORTER_OTLP_ENDPOINT=      # OTLP/HTTP collector: spans and trace-correlated logs go there
```
