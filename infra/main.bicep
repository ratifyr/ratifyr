// Core Azure infrastructure for ai-dev-workflow (architecture plan Section D).
//
// PARTIALLY VALIDATED: the sandbox-hosting pieces below (VNET/subnet delegation, ACI with a
// private IP, the user-assigned identity + AcrPull pull path) mirror a configuration actually
// exercised end-to-end against a real subscription during the Open Risk #1 investigation (plan
// Section C.3) -- real VNET, real delegated subnet, real ACI container groups (public and
// private IP), a real pushed sandbox image, and a real AzureContainerInstanceProvider.provision()
// call that connected via RuntimeConnection.for_uri and completed the JSON-RPC handshake. What's
// NOT validated is this exact main.bicep file verbatim (no Azure CLI or Bicep compiler was
// available to run `az bicep build`/`what-if` against the file itself) -- the underlying resource
// shapes are proven, the specific property wiring here has not been.
//
// Resolved, not excluded: the sandbox-hosting resource is Azure Container Instances, not any
// Container Apps primitive (dynamic sessions and plain Container Apps TCP-transport ingress were
// both tested and both failed with a reproducible connection timeout -- see the plan's Section
// C.3 for the full writeup).

@description('Short, unique-ish name prefix for all resources, "<prefix>-<target>" by convention (e.g. "contoso-nonprod", "contoso-prod", "contoso-<customer>"). Key Vault names are the tight constraint: "<namePrefix>-config" must stay within 24 chars, so the target slug caps at 12.')
param namePrefix string

@description('Azure region for all resources.')
param location string = resourceGroup().location

// No @secure() params: the boot secrets live in configVault below and reach both apps as Container
// Apps Key Vault references (`secrets: [{keyVaultUrl, identity}]` + `secretRef`), resolved by each
// app's own system-assigned identity. The product reads no vault itself (public-release design D15).
// scripts/seed-config-vault.sh creates every referenced name before the real deploy (deploy.yml).

@description('Whether agentApp/frontendApp take their boot secrets from configVault as Key Vault references. false ONLY for deploy.yml\'s one-time bootstrap pass (USE_KEY_VAULT_SECRETS env var): a reference resolves when a revision is created, through the app\'s own identity -- which has no Key Vault Secrets User grant until that first pass has created it -- and the vault holds no secrets until the seed step that runs after that pass.')
param useKeyVaultSecrets bool = true

@description('Platform admins: GitHub logins or id:<number>, comma-separated (frontend AIDW_ADMIN_GITHUB_LOGINS). Empty = no admin by login.')
param adminGithubLogins string = ''

@description('A GitHub org whose owners are also platform admins (frontend AIDW_ADMIN_GITHUB_ORG). Empty = no org rule.')
param adminGithubOrg string = ''

@description('Sign-in allowlist: GitHub orgs, comma-separated (frontend AIDW_ALLOWED_GITHUB_ORGS). With allowedGithubLogins also empty, any GitHub account may sign in.')
param allowedGithubOrgs string = ''

@description('Sign-in allowlist: GitHub logins, comma-separated (frontend AIDW_ALLOWED_GITHUB_LOGINS).')
param allowedGithubLogins string = ''

@description('Container image for the frontend, e.g. myacr.azurecr.io/ratifyr-frontend:sha. Placeholder default keeps a first, pre-CI deploy bootable; deploy.yml passes the real :sha via the FRONTEND_IMAGE env var read by infra/params/*.bicepparam.')
param frontendImage string = 'mcr.microsoft.com/k8se/quickstart:latest'

@description('Container image for the agent, same convention as frontendImage (AGENT_IMAGE env var).')
param agentImage string = 'mcr.microsoft.com/k8se/quickstart:latest'

@description('Tag of the sandbox image in this target\'s ACR that azure_aci.py provisions at runtime -- deploy.yml passes the git sha (SANDBOX_IMAGE_TAG env var), pinning sandboxes to the exact bytes CI scanned instead of a drifting :latest.')
param sandboxImageTag string = 'latest'

@description('Ingress targetPort for the agent app. 8123 always, except deploy.yml\'s bootstrap pass (AGENT_TARGET_PORT env var), which sets 80 to match frontendImage/agentImage\'s placeholder default -- Container Apps\' default TCP startup probe checks this exact port, and mcr.microsoft.com/k8se/quickstart listens on 80, not 8123. A probe that can never succeed times out exactly like the AcrPull deadlock this whole bootstrap pass exists to break, so the placeholder image and the port it actually listens on have to change together.')
param agentTargetPort int = 8123

@description('Ingress targetPort for the frontend app, same convention as agentTargetPort (FRONTEND_TARGET_PORT env var, 80 during bootstrap).')
param frontendTargetPort int = 3000

@description('Whether agentApp/frontendApp are wired to pull from the private ACR at all. false ONLY for deploy.yml\'s one-time "bootstrap container apps" pass (USE_ACR_REGISTRY env var), which exists to break an AcrPull chicken-and-egg: Container Apps tries to resolve every registry listed in `configuration.registries` whenever the resource is touched, regardless of which image the current revision actually requests -- so even switching to a public placeholder image (frontendImage/agentImage above) still hits the same 401 if the ACR is listed there before its AcrPull role assignment (below, itself keyed off this same not-yet-existing identity) has ever been granted. Omitting the ACR from `registries` entirely for that one bootstrap pass lets the container apps -- and their AcrPull grants -- finally succeed; the very next (unconditional, real-image) deploy defaults this back to true and pulls from ACR fine.')
param useAcrRegistry bool = true

@description('VNET address space for the sandbox subnet.')
param vnetAddressPrefix string = '10.10.0.0/16'

@description('Subnet address space, delegated to Microsoft.ContainerInstance/containerGroups.')
param aciSubnetAddressPrefix string = '10.10.1.0/24'

@description('Azure AD object id of the session database\'s AAD admin -- a person or group who can run the one-time CREATE USER grant for the agent\'s managed identity (see infra/README.md). Azure AD-only auth, no SQL password of any kind.')
param sqlAadAdminObjectId string

@description('Display name of the SQL AAD admin (shown in the Azure portal only).')
param sqlAadAdminLogin string

@description('Principal type of sqlAadAdminObjectId.')
@allowed(['User', 'Group'])
param sqlAadAdminPrincipalType string = 'User'

var acrName = replace('${namePrefix}acr', '-', '')
// ACI's own image reference always resolves through the ACR created below; the tag is pinned by
// the sandboxImageTag param so provision() (agent/src/sandbox/azure_aci.py) runs exactly what CI
// scanned and imported for this deploy.
var sandboxImage = '${acr.name}.azurecr.io/ratifyr-sandbox:${sandboxImageTag}'

resource logAnalytics 'Microsoft.OperationalInsights/workspaces@2023-09-01' = {
  name: '${namePrefix}-logs'
  location: location
  properties: {
    sku: { name: 'PerGB2018' }
    retentionInDays: 30
  }
}

resource acr 'Microsoft.ContainerRegistry/registries@2023-11-01-preview' = {
  name: acrName
  location: location
  sku: { name: 'Basic' }
  properties: {
    adminUserEnabled: false // CI authenticates via `az acr login` under its own OIDC identity
  }
}

// Sandbox networking (plan Section C.3): validated live -- ACI-to-ACI raw TCP through a
// delegated subnet's private IPs completed cleanly (exitCode 0, no timeout), unlike Container
// Apps' internal TCP ingress, which timed out reproducibly against the identical protocol.
resource sandboxVnet 'Microsoft.Network/virtualNetworks@2023-11-01' = {
  name: '${namePrefix}-vnet'
  location: location
  properties: {
    addressSpace: {
      addressPrefixes: [vnetAddressPrefix]
    }
    subnets: [
      {
        name: 'aci-subnet'
        properties: {
          addressPrefix: aciSubnetAddressPrefix
          delegations: [
            {
              name: 'aci-delegation'
              properties: {
                serviceName: 'Microsoft.ContainerInstance/containerGroups'
              }
            }
          ]
        }
      }
    ]
  }
}

// Identity the *sandbox* container groups run as (agent/src/sandbox/azure_aci.py's
// --assign-identity/--acr-identity) -- deliberately separate from the agent's own identity below,
// so a compromised sandbox (an untrusted repo's postCreateCommand, plan Section C.3 risk #4)
// only ever holds AcrPull, never the agent's own ACI-management permissions.
resource sandboxIdentity 'Microsoft.ManagedIdentity/userAssignedIdentities@2023-01-31' = {
  name: '${namePrefix}-sandbox-identity'
  location: location
}

resource sandboxAcrPull 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  // Idempotency trap (applies to every roleAssignment in this file): guid() must seed on values
  // known at deployment start, so principalId can't be used (ARM rejects it). If an identity-holding
  // resource is ever deleted and recreated, its principalId changes under the same assignment name
  // and every later deploy fails with RoleAssignmentUpdateNotPermitted -- fix by deleting the stale
  // assignment (`az role assignment delete --ids ...`) and re-running the deploy (runbook note).
  name: guid(acr.id, sandboxIdentity.id, 'AcrPull')
  scope: acr
  properties: {
    principalId: sandboxIdentity.properties.principalId
    principalType: 'ServicePrincipal'
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', '7f951dda-4ed3-4680-a7ca-43fe172d538d') // AcrPull
  }
}

// Single source of truth for session metadata (session_store.py) -- replaces the old
// `.ai-dev-workflow/sessions.json` git-committed file. Azure AD-only auth (azureADOnlyAuthentication:
// true below): no SQL login/password of any kind to manage or rotate. Only the agent connects
// (it's the sole reader AND writer -- the frontend calls the agent's HTTP API, never SQL
// directly, so there's exactly one schema-aware client). Basic tier: one logical writer
// (agentApp is pinned minReplicas=maxReplicas=1), one small table, low volume.
resource sqlServer 'Microsoft.Sql/servers@2023-08-01-preview' = {
  name: '${namePrefix}-sql'
  location: location
  // Required for deploy.yml's "grant agent identity on SQL" step: CREATE USER ... FROM EXTERNAL
  // PROVIDER resolves an Azure AD principal by NAME, which needs the server's own AAD identity to
  // query Microsoft Graph -- without one, that statement fails with pyodbc error 33134 ("Server
  // identity is not configured"), verified live against nonprod. The identity also needs the
  // Entra "Directory Readers" role -- an Entra directory role, not Azure RBAC, so it can't be
  // granted here; see infra/README.md's runbook (one-time, Global Admin/Privileged Role Admin).
  identity: {
    type: 'SystemAssigned'
  }
  properties: {
    administrators: {
      administratorType: 'ActiveDirectory'
      principalType: sqlAadAdminPrincipalType
      login: sqlAadAdminLogin
      sid: sqlAadAdminObjectId
      azureADOnlyAuthentication: true
    }
  }
}

resource sqlDatabase 'Microsoft.Sql/servers/databases@2023-08-01-preview' = {
  parent: sqlServer
  name: 'Ai-Dev-Workflow'
  location: location
  sku: {
    name: 'Basic'
    tier: 'Basic'
  }
  properties: {
    maxSizeBytes: 2147483648 // 2 GB -- Basic's own cap, far more than one small metadata table needs
  }
}

// No VNet integration on the Container Apps environment today (real scope increase to add --
// flagged in Known gaps below, not bundled into this change), so Container Apps egress uses
// unpredictable public IPs. AAD-only auth is what's actually locked down here; this firewall rule
// just lets Azure-hosted callers reach the server at all.
resource sqlAllowAzureServices 'Microsoft.Sql/servers/firewallRules@2023-08-01-preview' = {
  parent: sqlServer
  name: 'AllowAllWindowsAzureIps'
  properties: {
    startIpAddress: '0.0.0.0'
    endIpAddress: '0.0.0.0'
  }
}

resource containerAppsEnvironment 'Microsoft.App/managedEnvironments@2024-03-01' = {
  name: '${namePrefix}-env'
  location: location
  properties: {
    appLogsConfiguration: {
      destination: 'log-analytics'
      logAnalyticsConfiguration: {
        customerId: logAnalytics.properties.customerId
        sharedKey: logAnalytics.listKeys().primarySharedKey
      }
    }
  }
}

// Boot secrets each app reads from configVault (docs/CONFIG.md). The Key Vault secret name uses dashes,
// the env var the same name with underscores. Every name must exist and be ENABLED in the vault before
// a revision is created, or the revision fails to provision: scripts/seed-config-vault.sh seeds them.
var agentBootSecrets = ['AIDW-AGENT-SHARED-SECRET', 'AIDW-CONFIG-SECRET-KEY', 'AUTH-GITHUB-ID', 'AUTH-GITHUB-SECRET']
var frontendBootSecrets = ['AUTH-SECRET', 'AUTH-GITHUB-ID', 'AUTH-GITHUB-SECRET', 'AIDW-AGENT-SHARED-SECRET']

resource agentApp 'Microsoft.App/containerApps@2024-03-01' = {
  name: '${namePrefix}-agent'
  location: location
  properties: {
    managedEnvironmentId: containerAppsEnvironment.id
    configuration: {
      // Internal-only: only the frontend app (same environment) needs to reach this (plan
      // Section D) -- never exposed publicly.
      ingress: {
        external: false
        targetPort: agentTargetPort
        transport: 'http'
      }
      registries: useAcrRegistry ? [
        { server: '${acr.name}.azurecr.io', identity: 'system' }
      ] : []
      secrets: useKeyVaultSecrets ? map(agentBootSecrets, s => {
        name: toLower(s)
        keyVaultUrl: '${configVault.properties.vaultUri}secrets/${s}'
        identity: 'system'
      }) : []
    }
    template: {
      containers: [
        {
          name: 'agent'
          image: agentImage
          // The org LLM credential and per-user GitHub tokens are AES-GCM rows in the database
          // (agent/src/secret_store.py), set at runtime -- not env.
          env: concat(useKeyVaultSecrets ? map(agentBootSecrets, s => { name: replace(s, '-', '_'), secretRef: toLower(s) }) : [], [
            // 'azure' (ACI) is DISABLED since 2026-10-17: it selects a stub whose provision fails with
            // an explanation. Kept so the session list keeps working; no sandboxes run in this target.
            { name: 'SANDBOX_PROVIDER', value: 'azure' }
            { name: 'AZURE_RESOURCE_GROUP', value: resourceGroup().name }
            { name: 'AZURE_ACI_SANDBOX_IMAGE', value: sandboxImage }
            { name: 'AZURE_ACI_VNET_NAME', value: sandboxVnet.name }
            { name: 'AZURE_ACI_SUBNET_NAME', value: 'aci-subnet' }
            { name: 'AZURE_ACI_IDENTITY', value: sandboxIdentity.id }
            // The last SQL Server release's agent (the one this template deploys) and the move tool
            // (agent/src/move_from_sqlserver.py) take the Entra token connection path whenever this is set.
            { name: 'AZURE_SQL_SERVER', value: '${sqlServer.name}.database.windows.net' }
            { name: 'AZURE_SQL_DATABASE', value: sqlDatabase.name }
            // This template provisions Azure SQL Database, not PostgreSQL (docs/DEPLOY-AZURE.md, Option 2).
            // The last SQL Server release's agent runs on SQL Server by default, so this changes nothing for it;
            // it only states the engine. Later agents ignore it.
            { name: 'AIDW_DB_ENGINE', value: 'mssql' }
          ])
          resources: {
            cpu: json('0.5')
            memory: '1Gi'
          }
        }
      ]
      // Min 1, not 0: the agent holds in-memory intra-run LangGraph state (InMemorySaver);
      // scale-to-zero would drop any in-flight run on cold start (plan Section D).
      scale: {
        minReplicas: 1
        maxReplicas: 1
      }
    }
  }
  identity: {
    type: 'SystemAssigned'
  }
}

resource frontendApp 'Microsoft.App/containerApps@2024-03-01' = {
  name: '${namePrefix}-frontend'
  location: location
  properties: {
    managedEnvironmentId: containerAppsEnvironment.id
    configuration: {
      ingress: {
        external: true
        targetPort: frontendTargetPort
        transport: 'http'
      }
      registries: useAcrRegistry ? [
        { server: '${acr.name}.azurecr.io', identity: 'system' }
      ] : []
      secrets: useKeyVaultSecrets ? map(frontendBootSecrets, s => {
        name: toLower(s)
        keyVaultUrl: '${configVault.properties.vaultUri}secrets/${s}'
        identity: 'system'
      }) : []
    }
    template: {
      containers: [
        {
          name: 'frontend'
          image: frontendImage
          env: concat(useKeyVaultSecrets ? map(frontendBootSecrets, s => { name: replace(s, '-', '_'), secretRef: toLower(s) }) : [], [
            // GitHub-only sign-in (src/auth.ts): who may sign in and who is an admin.
            { name: 'AIDW_ADMIN_GITHUB_LOGINS', value: adminGithubLogins }
            { name: 'AIDW_ADMIN_GITHUB_ORG', value: adminGithubOrg }
            { name: 'AIDW_ALLOWED_GITHUB_ORGS', value: allowedGithubOrgs }
            { name: 'AIDW_ALLOWED_GITHUB_LOGINS', value: allowedGithubLogins }
            // Required behind Container Apps' ingress -- confirmed locally (Dockerfile smoke
            // test) that NextAuth otherwise rejects every request with UntrustedHost.
            { name: 'AUTH_TRUST_HOST', value: 'true' }
            // Pure env-var change per the plan's D table -- AGENT_URL is already externalized in
            // src/app/api/copilotkit/[[...slug]]/route.ts, defaulting to http://localhost:8123/.
            { name: 'AGENT_URL', value: 'https://${agentApp.properties.configuration.ingress.fqdn}' }
          ])
          resources: {
            cpu: json('0.5')
            memory: '1Gi'
          }
        }
      ]
      scale: {
        minReplicas: 0
        maxReplicas: 2
      }
    }
  }
  identity: {
    type: 'SystemAssigned'
  }
}

// Lets the agent's own identity create/delete ACI container groups (agent/src/sandbox/azure_aci.py)
// via `az container create/delete`. Scoped to the whole resource group, not just ACI resources --
// there is no built-in role narrower than Contributor for container-instance management alone.
// Flagged, not fixed: a real least-privilege follow-up (a custom role restricted to
// Microsoft.ContainerInstance/* actions) once this moves past "small internal tool" (plan
// Decision 4) -- Contributor is broader than this identity strictly needs today.
resource aciManagementRoleAgent 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  name: guid(resourceGroup().id, agentApp.id, 'Contributor')
  properties: {
    principalId: agentApp.identity.principalId
    principalType: 'ServicePrincipal'
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', 'b24988ac-6180-42a0-ab88-20f7382dd24c') // Contributor
  }
}

resource acrPullRoleAgent 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  name: guid(acr.id, agentApp.id, 'AcrPull')
  scope: acr
  properties: {
    principalId: agentApp.identity.principalId
    principalType: 'ServicePrincipal'
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', '7f951dda-4ed3-4680-a7ca-43fe172d538d') // AcrPull
  }
}

resource acrPullRoleFrontend 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  name: guid(acr.id, frontendApp.id, 'AcrPull')
  scope: acr
  properties: {
    principalId: frontendApp.identity.principalId
    principalType: 'ServicePrincipal'
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', '7f951dda-4ed3-4680-a7ca-43fe172d538d') // AcrPull
  }
}

// Boot-secret vault: the names in agentBootSecrets/frontendBootSecrets reach the apps as Container
// Apps Key Vault references (above). Read-only for both identities -- seeding is
// scripts/seed-config-vault.sh's job, so "Key Vault Secrets User" (getSecret) is exactly enough.
// The former "<namePrefix>-vault" (org LLM credential) is no longer declared: that credential is a
// database row now (agent/src/secret_store.py); an existing vault is left in place, unused.
resource configVault 'Microsoft.KeyVault/vaults@2023-07-01' = {
  // Key Vault names are globally unique across all of Azure AND capped at 24 chars -- a long
  // namePrefix fails this resource at deploy time before anything else.
  name: '${namePrefix}-config'
  location: location
  properties: {
    sku: {
      family: 'A'
      name: 'standard'
    }
    tenantId: subscription().tenantId
    enableRbacAuthorization: true
  }
}

resource kvSecretsUserRoleAgentConfig 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  name: guid(configVault.id, agentApp.id, 'KeyVaultSecretsUser')
  scope: configVault
  properties: {
    principalId: agentApp.identity.principalId
    principalType: 'ServicePrincipal'
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', '4633458b-17de-408a-b874-0445c86b69e6') // Key Vault Secrets User
  }
}

resource kvSecretsUserRoleFrontendConfig 'Microsoft.Authorization/roleAssignments@2022-04-01' = {
  name: guid(configVault.id, frontendApp.id, 'KeyVaultSecretsUser')
  scope: configVault
  properties: {
    principalId: frontendApp.identity.principalId
    principalType: 'ServicePrincipal'
    roleDefinitionId: subscriptionResourceId('Microsoft.Authorization/roleDefinitions', '4633458b-17de-408a-b874-0445c86b69e6') // Key Vault Secrets User
  }
}

output acrLoginServer string = '${acr.name}.azurecr.io'
output frontendUrl string = 'https://${frontendApp.properties.configuration.ingress.fqdn}'
output agentInternalUrl string = 'https://${agentApp.properties.configuration.ingress.fqdn}'
