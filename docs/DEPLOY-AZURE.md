# Deploying ratifyr on Azure

Bancroftway's own hosted deployment lives in a private operations repository and is not part of
this repository. This page is for anyone running ratifyr in their own Azure subscription.

There are two ways, and only the first one runs sessions today.

## Option 1: the compose stack on an Azure VM (runs sessions)

Follow [SELF_HOSTING.md](../SELF_HOSTING.md) on a Linux x86-64 VM of the size it asks for. Every
session's sandbox is a Docker container on that VM, which is the only sandbox provider that works
today.

The compose file wires the agent to its bundled PostgreSQL 18. Azure Database for PostgreSQL
should serve as well through the `AIDW_DB_*` settings (see [CONFIG.md](CONFIG.md)), but using it
from the compose stack needs your own compose override and is not a tested path.

## Option 2: Azure Container Apps with `infra/main.bicep` (no sessions yet)

[infra/main.bicep](../infra/main.bicep) provisions Log Analytics, a container registry, a Container
Apps environment with the frontend and the agent, an Azure SQL Database with Entra-only
authentication, a `<namePrefix>-config` Key Vault for the boot secrets, and the network and
identity a sandbox provider on Azure Container Instances would use.

**This template works up to the last release that stored its data in SQL Server.** It provisions
Azure SQL Database (and sets `AIDW_DB_ENGINE=mssql` on the agent); later releases store their data
in PostgreSQL, which it does not provision yet. Deploy that last SQL Server release's images with it
until it does.

**Sessions do not run on this deployment.** The Azure Container Instances sandbox provider is
disabled: `az container exec` passes no arguments or stdin and returns no exit code, so it cannot
run the sandbox's commands. The template still sets `SANDBOX_PROVIDER=azure`, which fails each
session's provisioning with that explanation. Sign-in, settings and reports work; runs need
Option 1.

What a deployment needs:

1. **Parameters.** Copy [infra/example.bicepparam](../infra/example.bicepparam) into your own
   deployment repository as `<target>.bicepparam` and fill in your values. Read ids from
   environment variables rather than committing them.
2. **A GitHub App** for sign-in, with the callback
   `https://<frontend-fqdn>/api/auth/callback/github` and the permissions listed in
   [SELF_HOSTING.md](../SELF_HOSTING.md). Sign-in is open to any GitHub account that can reach the
   URL unless `allowedGithubOrgs` or `allowedGithubLogins` is set. Admins come from
   `adminGithubLogins` (prefer `id:<number>`) or `adminGithubOrg`.
3. **Images.** Import the published ratifyr images into your registry by digest and pass them as
   `frontendImage` and `agentImage`.
4. **Boot secrets.** Both apps read their boot secrets from `<namePrefix>-config` as Container Apps
   Key Vault references, through each app's own identity. ratifyr itself reads no Key Vault. Create
   one enabled secret per name before the deploy that turns references on: `AUTH-SECRET`,
   `AUTH-GITHUB-ID`, `AUTH-GITHUB-SECRET`, `AIDW-AGENT-SHARED-SECRET` and
   `AIDW-CONFIG-SECRET-KEY`. On a brand-new resource group, deploy once as a bootstrap pass:
   `useKeyVaultSecrets=false`, `useAcrRegistry=false`, the default placeholder images, and
   `agentTargetPort=80` and `frontendTargetPort=80` to match them. That creates the vault, the app
   identities and their grants. Write the secrets, then deploy again with every one of these at its
   default and your real images.
5. **Deploy.**

   ```sh
   az deployment group create -g <resource-group> -f infra/main.bicep -p <target>.bicepparam
   ```

6. **Database access.** Once, grant the SQL server's managed identity the Entra **Directory
   Readers** role, so it can resolve the agent's identity by name. Then, as a member of the SQL
   admin group, create the agent's database user and apply the migrations:

   ```sql
   CREATE USER [<namePrefix>-agent] FROM EXTERNAL PROVIDER;
   ALTER ROLE db_datareader ADD MEMBER [<namePrefix>-agent];
   ALTER ROLE db_datawriter ADD MEMBER [<namePrefix>-agent];
   ```

   ```sh
   cd agent && uv run python -m src.db_migrate
   ```

The LLM credential is not a boot secret: an admin saves it under **Settings → Organization**,
where it is sealed in the database. After changing a Key Vault value, restart the revision, because
references are read when a revision starts.

## Runs in flight during an upgrade

An agent restart interrupts any run that is in the middle of a stage, and nothing resumes it
automatically. A run paused at a human gate is safe: its approved stages live in the repository's
`.ai-dev-workflow/` files, and the checkpoint database keeps the open gate when it sits on a
persistent volume (`AIDW_CHECKPOINT_DB`; the compose stack's `agent-data` volume does this). The one
exception is a freshly drafted tech-stack waiting at its gate, which is re-detected on the next run.

After a restart, mark the interrupted runs so their owners see a clear message instead of a stale
"in progress":

```sh
cd agent && uv run python -m src.deploy_drain --run
```

It marks every session that is in progress and not waiting at a gate as failed with "interrupted by
deploy -- resubmit to retry". Without `--run`, the module runs its own self-check instead.
