# Self-hosting ratifyr

**Read this first.** Out of the box, anyone who can reach your ratifyr URL and has a GitHub account
can sign in, and every signed-in user can run arbitrary code as the owner of the agent host's Docker
daemon: a session builds and tests repository code, the agent holds the Docker socket to start those
sandboxes, and no user or admin role contains that. Restrict sign-in under **Settings → Advanced →
Sign-in and admins** (or with `AIDW_ALLOWED_GITHUB_ORGS` / `AIDW_ALLOWED_GITHUB_LOGINS` in `.env` from
the first start), or keep the service on a private network, and run it on a dedicated
machine or VM, never a shared workstation. A Docker socket proxy does not help: the agent needs
`docker create` with volumes and `--cap-add NET_ADMIN`, which is root on the host either way. It
also cuts the other way: you, the operator, hold `AIDW_CONFIG_SECRET_KEY`, so you can read every
user's stored GitHub token and through it every repository they authorised. You are the data
controller of your deployment.

## What you need

- A Linux x86-64 machine or VM: 8 vCPU, 16 GB RAM, 60 GB free disk. The SQL Server image is
  x86-64 only.
- Docker Engine 27 or later with the Compose plugin (`docker compose version`).
- 5 to 7 GB of image downloads on the first start, and more for each session's sandbox image.
- About 9.4 GB more for the scan image (`ghcr.io/ratifyr/codescan`), pulled when the first session
  starts: the full check runs in short-lived containers started from it, and every sandbox mounts its
  quick-check tools ([docs/SANDBOX.md](docs/SANDBOX.md)). A session does not start without it, so a host
  with no registry access needs it pulled beforehand, at the digest `AIDW_SCAN_IMAGE` or the release pins.
- A GitHub account that can create a GitHub App for your user or organization.
- An Anthropic API key for the organization, or none: each person can instead save their own Claude
  subscription token under **My settings**; a session then runs on the plan of whoever is working on it.

The stack has four services in `docker-compose.yml`: `frontend` (the web app, port 3000 on
loopback), `agent` (the API, not published), `mssql` (SQL Server 2022 Express on an internal
network) and `migrate` (a one-shot that creates the database and applies migrations).

## 1. Register a GitHub App

The App is both the sign-in and the repository access. A plain OAuth App also works if you cannot
install apps; a personal access token is for automated tests only.

1. On GitHub, open **Settings → Developer settings → GitHub Apps → New GitHub App** (under your
   organization's settings for an organization-owned App). Set the homepage URL to your `AUTH_URL`.
2. Set the **Callback URL** to `http://localhost:3000/api/auth/callback/github` when the browser
   runs on the same machine, or `https://<your-host>/api/auth/callback/github` behind a TLS proxy.
   Leave **Expire user authorization tokens** on: the agent refreshes tokens during long runs.
   Clear **Webhook → Active**; ratifyr uses no webhooks.
3. Under **Permissions**, grant repository **Contents: Read and write**, **Pull requests: Read and
   write** and **Metadata: Read-only**, and organization **Members: Read-only**.
4. Create the App, then **Install App** on your account or organization and choose the repositories
   ratifyr may work on.
5. Copy the **Client ID**, and generate a **client secret**. These become `AUTH_GITHUB_ID` and
   `AUTH_GITHUB_SECRET`.

## 2. Configure and start

From a checkout of the release tag:

```sh
sh scripts/selfhost-init.sh
```

The script copies `.env.selfhost.example` to `.env` with random secrets, two SQL passwords and the
Docker socket's group filled in. It refuses to overwrite an existing `.env`. Then edit `.env`:

- `AUTH_GITHUB_ID` and `AUTH_GITHUB_SECRET` from step 1.
- `AIDW_ADMIN_GITHUB_LOGINS` with your own `id:<number>`. Find it with
  `gh api users/<login> --jq .id`.
- `ACCEPT_EULA=Y` once you have read the
  [SQL Server EULA](https://go.microsoft.com/fwlink/?linkid=857698) and the license of the Microsoft
  ODBC Driver 18 for SQL Server, which the agent image includes (`/licenses/msodbcsql18/LICENSE.txt`).
  Setting it accepts both.
- Optional: `AIDW_ALLOWED_GITHUB_ORGS` or `AIDW_ALLOWED_GITHUB_LOGINS` to restrict sign-in from the
  first start. You can also set them later under **Settings → Advanced → Sign-in and admins**.
- `ANTHROPIC_API_KEY`, or save the key later under **Settings → Organization**.

```sh
docker compose up -d
docker compose ps        # mssql healthy, migrate exited 0, agent and frontend running
```

**TLS.** The frontend listens on `127.0.0.1:3000` only. To serve other machines, put a
TLS-terminating reverse proxy in front and set `AUTH_URL=https://<your-host>`. A proxy on the same
host can keep the loopback binding, for example `caddy reverse-proxy --from <your-host> --to
localhost:3000`. Set `FRONTEND_BIND=0.0.0.0` only when the proxy runs elsewhere. The frontend
refuses to start when `AUTH_URL` is plain `http://` and not a loopback address, because the GitHub
callback and the session cookie would cross the network unencrypted.

## 3. First sign-in and first run

Open your `AUTH_URL` and sign in with GitHub. An admin login sees **Settings → Organization**; save
the Anthropic API key there if `.env` does not set it, or save your own Claude subscription token
under **My settings** (the page explains `claude setup-token`). Pick a repository the App is installed on and
start a session with the ticket in `docs/scenarios/greenfield-hello-ticket.md`. The first session
pulls the sandbox image, which takes several minutes.

**LLM cost.** Every run spends your Anthropic API credit, and one run makes many model calls across
its stages. Set a spend limit in the Anthropic Console before your first run. A session on a
person's own Claude subscription is bound by that plan's usage limits instead.

## Build the images yourself

The published images are built exactly this way (`.github/workflows/release.yml`), from a checkout of
the release tag, on the base images `.github/base-images.lock` pins by digest:

```sh
lock() { grep "^$1=" .github/base-images.lock; }
docker build --build-arg "$(lock BASE_NODE)" -t ratifyr-frontend:local .
docker build --build-context repo=. --build-arg "$(lock BASE_PYTHON)" -t ratifyr-agent:local agent
docker build --build-context src=agent/src --build-context repo=. \
  --build-arg "$(lock BASE_IMAGE)" \
  -t ratifyr-sandbox:local agent/sandbox-image
AIDW_AGENT_IMAGE=ratifyr-agent:local AIDW_FRONTEND_IMAGE=ratifyr-frontend:local \
  AIDW_SANDBOX_IMAGE=ratifyr-sandbox:local sh scripts/selfhost-init.sh
```

Run them from the repository root. The sandbox image is about 6.6 GB unpacked and its first build
takes tens of minutes. The agent build fetches the stack templates from `ratifyr/stacks` at the commit
`agent/templates.lock.json` pins; with no network to GitHub, clone that repository at that commit and
add `--build-context stacks=<the clone> --build-arg TEMPLATES_REPO=/stacks`. A local image name like
`ratifyr-sandbox:local` is used only while it is present on the host and is never pulled.

## Bring your own stacks

The tech stacks the picker offers, and the convention files ratifyr writes into repositories
(`AGENTS.md`, `Directory.Build.props`, `ruff.toml`, the Playwright config), come from the MIT
repository [`ratifyr/stacks`](https://github.com/ratifyr/stacks). The agent image carries the revision
pinned in `agent/templates.lock.json` at `/app/templates`. To use your own, fork that repository
(its README explains every file and the rules for changing one), then pick one of two shapes:

- **Mount it, no rebuild.** Add a read-only volume to the `agent` service in `docker-compose.yml`
  and leave `AIDW_TEMPLATES_DIR` at its default:

  ```yaml
      volumes:
        - ./stacks:/app/templates:ro
  ```

  On Azure Container Apps, mount an Azure Files share at `/app/templates` the same way.
- **Bake it into the image.** Build the agent image from your fork:

  ```sh
  docker build --build-context repo=. \
    --build-arg "$(grep '^BASE_PYTHON=' .github/base-images.lock)" \
    --build-arg TEMPLATES_REPO=https://github.com/acme/stacks.git \
    --build-arg TEMPLATES_REF=v3 -t acme/ratifyr-agent agent/
  ```

  Run it from the repository root: `repo=.` gives the build the scripts that generate the image's
  `/licenses/THIRD-PARTY-NOTICES.md`, and `base-images.lock` pins the base by digest.

  `TEMPLATES_REF` is your fork's own tag or commit; without it the build insists on the commit the
  lock pins. `/app/templates/resolved.txt` records what was built.

The agent checks the directory when it starts and refuses to start on a problem (a missing file, a
duplicate stack id, an unsupported `schema_version`), naming each one. Run the same check in your
fork's CI with `python -m src.templates_check <dir>` from the agent image. A stack `id` is stamped
into every session that picked it: add new ids, never rename or reuse one.

## Upgrade

Read the release notes and back up first (below). Then set the new tags in `.env`
(`AIDW_FRONTEND_IMAGE`, `AIDW_AGENT_IMAGE`), pull, and check that neither image has been withdrawn
before you start them. `scripts/check-revoked.sh` reads the signed `revoked.json` on the `badges`
branch (verifying its signature when `cosign` is installed) and exits non-zero for a revoked digest
or when it cannot read the list:

```sh
docker compose pull
sh scripts/check-revoked.sh "$(grep '^AIDW_FRONTEND_IMAGE=' .env | cut -d= -f2-)" \
                            "$(grep '^AIDW_AGENT_IMAGE=' .env | cut -d= -f2-)"
docker compose stop agent
docker compose up -d
```

Stopping the agent first lets `migrate` apply every pending migration, including the ones that drop
old columns, before the new agent starts. If an agent is running, `migrate` applies only the
additive migrations and logs which ones wait; stop the agent and run `docker compose up -d` again.

## Rollback

Before upgrading, record the digests you run:

```sh
docker image inspect --format '{{index .RepoDigests 0}}' ghcr.io/ratifyr/ratifyr-agent:v0.1.0
```

To roll back, set `AIDW_FRONTEND_IMAGE` and `AIDW_AGENT_IMAGE` to those `...@sha256:` values and run
`docker compose up -d`. Migrations only move forward: when the upgrade applied one that drops data,
restore the pre-upgrade backup as well.

## Backup and restore

Back up the database, the agent's data volume and `.env` together. `AIDW_CONFIG_SECRET_KEY` in
`.env` seals the secrets stored in the database, and nothing stored can be read without it.

```sh
docker compose exec mssql sh -c '/opt/mssql-tools18/bin/sqlcmd -S localhost -U sa -P "$MSSQL_SA_PASSWORD" -C -b \
  -Q "BACKUP DATABASE [ratifyr] TO DISK = N'"'"'/var/opt/mssql/data/ratifyr.bak'"'"' WITH INIT"'
docker compose cp mssql:/var/opt/mssql/data/ratifyr.bak ./ratifyr.bak
docker compose cp agent:/app/data ./agent-data
```

To restore, stop the agent, copy the file back with `docker compose cp`, run `RESTORE DATABASE
[ratifyr] FROM DISK = N'/var/opt/mssql/data/ratifyr.bak' WITH REPLACE` the same way, and start the
agent.

## Rotating secrets

- **`AIDW_CONFIG_SECRET_KEY`**: stop the agent, re-seal the stored rows, then start it with the new
  key. The command refuses while an agent runs.

  ```sh
  docker compose stop agent
  docker compose run --rm --no-deps --entrypoint /app/.venv/bin/python agent -m src.config_secrets rekey OLD_KEY NEW_KEY
  # put NEW_KEY in .env as AIDW_CONFIG_SECRET_KEY
  docker compose up -d
  ```

- **`AIDW_SQL_PASSWORD`**: change it in `.env`, then `docker compose stop agent` and
  `docker compose up -d`. The migrate step re-applies the password to the agent's login.
- **`MSSQL_SA_PASSWORD`**: SQL Server reads it only when the database is first created. Change it
  with `ALTER LOGIN sa WITH PASSWORD = N'...'` through `sqlcmd` as above, then update `.env`.
- **`AUTH_SECRET`**: change it and restart the frontend. Everyone is signed out.
- **`AIDW_AGENT_SHARED_SECRET`**: change it and run `docker compose up -d`; both services restart.

## What connects out

Vendor telemetry, usage analytics, crash reports and update checks are turned off in every service
(`telemetry-optouts.env`), and SQL Server's usage data collection is off (`docker-compose.yml`).
The stack contacts only these destinations:

- **GitHub** (`github.com`, `api.github.com`): sign-in, repositories, pull requests and token refresh.
- **Anthropic** (`api.anthropic.com`): every model call, from the agent and from sandboxes.
- **Package registries** (`registry.npmjs.org`, `pypi.org`, `api.nuget.org`, `dot.net` and the
  mise registry): dependency installs inside sandboxes, and the on-demand Claude Code CLI install.
- **Vulnerability databases** (`ghcr.io`, `osv-vulnerabilities.storage.googleapis.com`,
  `grype.anchore.io`): scanner database refreshes.
- **Image registries**: pulling the ratifyr, SQL Server, sandbox and scan images.
- **An OpenTelemetry endpoint**, only if you set `OTEL_EXPORTER_OTLP_ENDPOINT` in `.env` (and clear
  `OTEL_TRACES_EXPORTER=none`, which keeps tracing off by default).

## Third-party terms

Running the stack means accepting terms that are between you and each vendor:

- **Microsoft SQL Server 2022 Express**: the SQL Server EULA you accept with `ACCEPT_EULA=Y`.
- **Microsoft ODBC Driver 18 for SQL Server**, inside the agent image: its license
  (`/licenses/msodbcsql18/LICENSE.txt` in the image), which you accept with the same `ACCEPT_EULA=Y`.
- **Anthropic**: your API key is used under Anthropic's Commercial Terms, and the Claude Code CLI is
  downloaded on demand under your own acceptance of its terms. A person who saves their own Claude
  subscription token uses it under the terms of their own Claude plan; ratifyr uses it only for the
  work that person drives, never for another person's.
- **GitHub**: your GitHub App runs under the GitHub Terms of Service.
- **Open-source components** in the images: `THIRD-PARTY-NOTICES.md`.

ratifyr itself is licensed under the Business Source License 1.1 in `LICENSE`.
