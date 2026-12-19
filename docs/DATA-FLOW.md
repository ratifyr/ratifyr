# Data flow

Every host a ratifyr deployment contacts, and where each call runs. The **agent host** is the
machine running the compose stack (the web app, the agent and the database). A **sandbox** is the
per-session container that holds a clone of your repository and runs its code.

Every tool we ship is opted out of vendor telemetry; tools your repository installs are yours. The
opt-outs are in [telemetry-optouts.env](../telemetry-optouts.env), and CI checks that every
service and image takes them. ratifyr has no usage analytics and no online license check.

## Hosts

| Destination | Why | Runs on |
|---|---|---|
| Your LLM provider: `api.anthropic.com` (Claude) or GitHub Copilot's endpoints (Copilot) | Every model call | The sandbox, through the agent CLI, and the agent host |
| `github.com`, `api.github.com` (or your GitHub Enterprise Server) | Clone, push, pull requests, repository listing, token refresh | Agent host for API calls and token refresh; the sandbox for clone and push |
| `github.com` | Sign-in through your GitHub App. No identity provider of any other kind is used | The web app on the agent host |
| `registry.npmjs.org`, `pypi.org`, `api.nuget.org`, `dot.net` and the mise registry | Dependency and SDK installs your repository declares (`bootstrap.sh`, builds, tests) | The sandbox |
| `registry.npmjs.org` and `downloads.claude.ai`; `github.com` release downloads | The Claude Code CLI, and Azure Functions Core Tools for an Azure Functions repository: installed once per host and pinned version, on first use, checked against `tools.lock.json` | The agent host, through a short-lived helper container |
| `mirror.gcr.io` and `ghcr.io` (trivy's database, with their redirect hosts), `osv-vulnerabilities.storage.googleapis.com` | Vulnerability databases for trivy and OSV-Scanner, refreshed at session start at most every `AIDW_SCAN_DATA_REFRESH_MAX_AGE_HOURS` (default 24; `0` = never, scans then use the copy the image ships, trivy's unpacked from its compressed archive into the volume). trivy 0.76.2 downloads from `mirror.gcr.io/aquasec/trivy-db:2` | The agent host, through a short-lived helper container |
| Image registries (`ghcr.io` or Docker Hub, and `mcr.microsoft.com` for the move from SQL Server) | Pulling the ratifyr, PostgreSQL and sandbox images, and SQL Server's for the move | The agent host's Docker daemon |
| Your OpenTelemetry endpoint | Traces, only if you set `OTEL_EXPORTER_OTLP_ENDPOINT` | The agent host |

Nothing else. A sandbox cannot reach private address ranges, the cloud metadata address or the
agent itself; a host firewall rule rejects them.

## What stays where

| Data | Where it lives | Leaves your deployment? |
|---|---|---|
| Provenance record (`.ai-dev-workflow/provenance.jsonl`: run id, times, repository fingerprint, version, image digest, license status, stages, seat counts) | Written into your repository | Never transmitted |
| Your source code and generated code | Your repository and the session's sandbox | Only to your LLM provider, as context for model calls, and to GitHub when ratifyr pushes |
| GitHub tokens, the model credential | The database, sealed with `AIDW_CONFIG_SECRET_KEY` | Only to GitHub and your LLM provider |
| Sessions, settings, Metrics Reports, monthly seat use | The database | No |
| Run state (checkpoints) | The agent's data volume | No |

## Cost and hardware

Model calls are billed by your LLM provider to your own key or seat; ratifyr adds no charge per
call. One run makes many calls across its stages, so set a spend limit with your provider before the
first run. The hardware a deployment needs is listed in [SELF_HOSTING.md](../SELF_HOSTING.md).
