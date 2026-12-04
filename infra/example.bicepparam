// Example parameters for deploying ratifyr to your own Azure subscription with infra/main.bicep.
// Copy it to <target>.bicepparam in your deployment repository and fill in your values; keep ids
// out of git by reading them from environment variables, as below. CI builds this file to check
// that every required parameter of main.bicep has a value.
using 'main.bicep'

// "<prefix>-<target>": every resource name derives from it. Key Vault names cap at 24 characters,
// so "<namePrefix>-config" leaves 17 for the prefix.
param namePrefix = 'contoso-nonprod'

// The Entra group that administers the SQL server (its members can run migrations).
param sqlAadAdminObjectId = readEnvironmentVariable('SQL_AAD_ADMIN_OBJECT_ID', '00000000-0000-0000-0000-000000000000')
param sqlAadAdminLogin = 'contoso-sql-admins'
param sqlAadAdminPrincipalType = 'Group'

// Images: your ACR copies of the published ratifyr images (import them by digest).
param frontendImage = readEnvironmentVariable('FRONTEND_IMAGE', 'mcr.microsoft.com/k8se/quickstart:latest')
param agentImage = readEnvironmentVariable('AGENT_IMAGE', 'mcr.microsoft.com/k8se/quickstart:latest')
param sandboxImageTag = readEnvironmentVariable('SANDBOX_IMAGE_TAG', 'latest')

// Sign-in: open to any GitHub account unless an allowlist is set; admins by GitHub login or id:<n>.
param adminGithubLogins = readEnvironmentVariable('ADMIN_GITHUB_LOGINS', '')
param allowedGithubOrgs = readEnvironmentVariable('ALLOWED_GITHUB_ORGS', '')
param allowedGithubLogins = readEnvironmentVariable('ALLOWED_GITHUB_LOGINS', '')
