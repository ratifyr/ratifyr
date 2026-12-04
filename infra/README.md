# Infrastructure (architecture plan Section D)

`main.bicep` provisions: Log Analytics, Azure Container Registry, a Container Apps environment,
the two persistent services (frontend, agent), an Azure SQL Database (session metadata --
`agent/src/session_store.py`, replacing the old `.ai-dev-workflow/sessions.json` git-committed
file), and the sandbox networking/identity pieces (a VNET with a subnet delegated to
`Microsoft.ContainerInstance/containerGroups`, and a user-assigned identity for sandbox
containers with AcrPull already granted). It does **not** provision the per-session sandbox
containers themselves — those are created and destroyed on demand by
`agent/src/sandbox/azure_aci.py` (`AzureContainerInstanceProvider`) at runtime, one ACI container
group per session, not by this template. **ACI sandboxes are disabled since 2026-10-17**:
`SANDBOX_PROVIDER=azure` selects a stub whose `provision` fails with an explanation, because
`az container exec` passes no arguments or stdin and returns no exit code. The networking, identity
and Contributor role below are kept so the provider can be re-enabled.

The sandbox-hosting *decision* (Azure Container Instances, not any Container Apps primitive) was
resolved by testing live against a real subscription — see the comment at the top of
`main.bicep` and the plan's Section C.3 for the full writeup. The VNET/subnet/identity shapes
here mirror what was actually exercised end-to-end in that session (real VNET, real delegated
subnet, real ACI container groups with both public and private IPs, a real pushed sandbox image,
a real `AzureContainerInstanceProvider.provision()` call that connected and completed the
JSON-RPC handshake).

The template is CI-validated on every PR (`az bicep build` + `build-params` in
`.github/workflows/ci.yml`), and **no secrets are parameters**: both apps take their boot
secrets from the `<namePrefix>-config` Key Vault as Container Apps Key Vault references, resolved
by each app's own identity (see "Config vault seeding" below), so a deployment needs only the ids
in `infra/params/<target>.bicepparam`. The sign-in allowlist and admin logins are bicep
parameters too (`allowedGithubOrgs`, `allowedGithubLogins`, `adminGithubLogins`, `adminGithubOrg`).

## Deployment targets and the pipeline

Deploys are fully pipeline-driven by the deploy workflow in Bancroftway's private ops repository
(`deploy.yml` and `seed-config-vault.yml` live there, not in this repository; a self-hoster's own
pipeline replaces them -- see [docs/DEPLOY-AZURE.md](../docs/DEPLOY-AZURE.md)): merge to `dev` deploys every target listed under `dev` in
`.github/deploy-targets.json` (home `nonprod`), merge to `main` deploys every target under
`main` (home `prod` plus every customer tenant, simultaneously). A **target** is:

- a GitHub Environment named `<target>` carrying `AZURE_CLIENT_ID`, `AZURE_TENANT_ID`,
  `AZURE_SUBSCRIPTION_ID`, `RESOURCE_GROUP`, `ACR_NAME`, `NAME_PREFIX` as environment variables
  (no secrets: OIDC federation replaces credentials), and
- `infra/params/<target>.bicepparam` with that tenant's ids (`namePrefix = aidw-<target>`).

### Onboarding a new target (env or customer tenant)

Run `infra/onboard-target.ps1` as an admin in the target tenant — it creates the deploy app
registration + federated credential, the sign-in app registration with the `Admin`/`Member` App
Roles and assignment-required, the `aidw-sql-admins` group (deploy SP as member, so the pipeline
can run the SQL grant/migrations/drain), the resource group, and the least-privilege deploy
grants (Contributor + conditioned RBAC Administrator). It prints the GitHub Environment values
and the bicepparam skeleton. Then follow its printed steps 1-5.

**One-time, before the first Deploy run: grant the SQL server's identity Directory Readers.**
`main.bicep`'s `sqlServer` has a `SystemAssigned` identity (required for the "grant agent identity
on SQL" step's `CREATE USER ... FROM EXTERNAL PROVIDER`, which resolves an Azure AD principal by
name via Microsoft Graph) -- but an Azure RBAC role can't grant that identity the Entra **directory**
role it needs to actually query Graph. After the first Deploy run creates the SQL server (or any
`az deployment group create` against this template), grant it yourself (Global Admin / Privileged
Role Admin in the target tenant):
```bash
SQL_IDENTITY=$(az sql server show -g <rg> -n <namePrefix>-sql --query identity.principalId -o tsv)
az rest --method POST --url "https://graph.microsoft.com/v1.0/roleManagement/directory/roleAssignments" --body "{
  \"principalId\": \"$SQL_IDENTITY\",
  \"roleDefinitionId\": \"88d8e3e3-8f55-4a1e-953a-9b9898b8876b\",
  \"directoryScopeId\": \"/\"
}"
```
Skipped, the "grant agent identity on SQL" deploy step fails with pyodbc 33134 ("Server identity is
not configured") -- verified live against nonprod. Propagation is usually fast but give it a few
minutes before re-running.

**The first Deploy run for a new target is EXPECTED to fail at the smoke step**: the deploy job
itself seeds `<namePrefix>-config` with `REPLACE-ME` placeholders (below), but both apps still
crash-loop until a human pastes real values over them. Fill in the vault, restart both container
apps (`az containerapp revision restart`), re-run the Deploy workflow — every step is idempotent.

### Config vault seeding

The first deploy's bootstrap pass creates `<namePrefix>-config`; the pipeline never holds app
secrets, so something else has to write into it: one secret per env var, `_` → `-` (`AUTH_SECRET`
→ `AUTH-SECRET`). The names are `infra/main.bicep`'s `agentBootSecrets` / `frontendBootSecrets`:
`AUTH-SECRET`, `AUTH-GITHUB-ID`, `AUTH-GITHUB-SECRET`, `AIDW-AGENT-SHARED-SECRET`,
`AIDW-CONFIG-SECRET-KEY`. A Key Vault reference resolves when a revision is created, so every one of
them must exist and be **enabled** before the real deploy, or the revision fails to provision.

**Automatic, every deploy (creates only what's missing, never overwrites a real value):**
`deploy.yml`'s "seed config vault (placeholders)" step runs `scripts/seed-config-vault.sh` after the
bootstrap pass and BEFORE the real bicep deploy, on every push. It self-grants
`Key Vault Secrets Officer` on the vault (the deploy SP's RBAC-Administrator role is already
conditioned to allow exactly this, see onboard-target.ps1), then for each name uses that
environment's `CONFIG_<NAME>` GitHub secret if you've set one (e.g. `CONFIG_AUTH_SECRET` for
`AUTH_SECRET`), generates `AIDW-CONFIG-SECRET-KEY` if it has none, and otherwise writes an obvious
`REPLACE-ME` placeholder so `az keyvault secret list` shows you exactly what still needs a real
value. The org LLM credential is not a boot secret: an admin saves it on Settings → Organization
(database secret store).

**Manual re-run (adding a newly-required secret to an already-deployed target without waiting for
the next push):** the same script via the `Seed Config Vault` workflow (`workflow_dispatch`,
target = the GitHub Environment name).

**Fully manual (copying from an existing environment, or fixing up one secret):**
`az keyvault secret show` → `set` loop, same `_`→`-` naming. Grant yourself
`Key Vault Secrets Officer` on the vault first.

Either way: the GitHub App's client secret has no expiry, but rotate it like any credential.
After changing a vault value, restart the revision (`az containerapp revision restart`) -- Key Vault
references are read when a revision starts.

### Idempotency notes

- `az deployment group create` (incremental mode) is safe to re-run; a no-op deploy takes ~1-2
  minutes. Resources *removed* from the template are NOT deleted — clean up manually.
- `<prefix>-vault` (the former org-credential vault) is no longer in the template; an existing one
  is left in place, unused -- delete it once its credential has been re-saved in Settings.
- Key Vault soft-delete: a deleted `<prefix>-config` blocks recreation under the same
  name for 90 days (`az keyvault recover`, or purge). Purge protection is deliberately off for
  now (documented prod-hardening option).
- Role assignments seed `guid()` on resource ids (ARM can't use principalIds in names). If an
  identity-holding resource is deleted and recreated, delete the stale assignment
  (`az role assignment delete`) before the next deploy or it fails with
  `RoleAssignmentUpdateNotPermitted`.
- Rollback = re-run the Deploy workflow from the last good commit (images are `:sha`-pinned,
  the bicep deployment records them).

## One-time GitHub App registration (sign-in)

Sign-in is GitHub only (public-release design D14). Register a GitHub App per target under the
GitHub org that owns the repositories (Settings → Developer settings → GitHub Apps):

1. Callback URL `https://<frontend-fqdn>/api/auth/callback/github` (add
   `http://localhost:3000/api/auth/callback/github` for a dev app). "Expire user authorization
   tokens" may stay on -- the agent refreshes tokens itself during long runs.
2. Repository permissions: Contents and Pull requests read/write, Metadata read. Organization
   permission: Members read (only needed for `allowedGithubOrgs` / `adminGithubOrg`).
3. Install the App on the org, on the repositories ratifyr may work on.
4. Client id → vault secret `AUTH-GITHUB-ID`; generate a client secret → `AUTH-GITHUB-SECRET`.
   Both apps read them: the frontend signs users in, the agent refreshes tokens.
5. Admins: `adminGithubLogins` (logins or `id:<number>`) and/or `adminGithubOrg` (its owners) in
   `infra/params/<target>.bicepparam`. Sign-in is open to any GitHub account that can reach the
   URL unless `allowedGithubOrgs` / `allowedGithubLogins` are set.

## SQL grant + migrations (automated)

The pipeline runs both on every deploy, idempotently, as the deploy SP (a member of the
`aidw-sql-admins` group, which is the SQL Server's AAD admin): the `IF NOT EXISTS`-guarded
`CREATE USER [<namePrefix>-agent] FROM EXTERNAL PROVIDER` + `db_datareader`/`db_datawriter`
grants, then `uv run python -m src.db_migrate`. Only `agentApp` gets a grant; the frontend never
touches SQL directly (it calls the agent's `/sessions` HTTP API). Manual fallback (portal Query
Editor as any `aidw-sql-admins` member) is the same SQL — see `deploy.yml`'s grant step.

## Known gaps

- A new boot secret fails the revision of every tenant whose vault lacks it: add it to
  `scripts/seed-config-vault.sh` in the same change, so the seed step creates it before the deploy.
- No custom domain/TLS config beyond the platform-managed `*.azurecontainerapps.io` certificate
  — a likely customer-tenant ask, unaddressed today.
- The agent's own identity is granted resource-group-scoped **Contributor** to manage ACI
  container groups — broader than strictly needed (no built-in role is narrower for
  container-instance management alone). A custom least-privilege role is the follow-up once this
  moves past "small internal tool" scale.
- (ACI is disabled; this is why.) `exec_in_sandbox` in `azure_aci.py` (needed by Section B's persistence layer against an Azure
  sandbox) uses the same pattern as the local Docker provider but has not been verified to
  survive `az container exec`'s command-line handling the way `docker exec` does — ACI's
  container-*create*-time `--command-line` was empirically found to naively whitespace-split
  rather than invoke a shell, which is exactly the kind of thing that silently breaks shell
  operators (`&&`, `|`, `>`) if `exec` behaves the same way. It does not: it takes no arguments or stdin and returns no exit code.
- The SQL Server has no VNet integration/private endpoint — the Container Apps environment isn't
  VNet-injected today, so a tight firewall rule isn't practical without adding that (real scope
  increase). Azure AD-only auth is the actual lock (no SQL password exists to leak); the
  `AllowAllWindowsAzureIps` firewall rule just admits Azure-hosted callers at the network layer.
